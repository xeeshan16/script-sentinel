"""``sentinel`` command-line interface."""

from __future__ import annotations

import asyncio
import contextlib
import enum
import getpass
import json
import math
import signal as os_signal
import sys
import uuid
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel import (
    __version__,
    audit,
    auth,
    authorization,
    csp_builder,
    csp_policy,
    evidence,
    explain,
    findings,
    heuristics,
    limitstore,
    oidc,
    outbox,
    scanner,
    schedule,
    signing,
    sites,
    versions,
    violations,
    webhooks,
)
from script_sentinel.changes import severity_at_least
from script_sentinel.config import Settings
from script_sentinel.csp_reports import PayloadError, UnsupportedContentTypeError
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import (
    ApiKey,
    ApiKeyRole,
    ApprovalScope,
    AuthorizationEvent,
    AuthorizationStatus,
    ChangePolicy,
    CspDisposition,
    CspViolation,
    DeliveryStatus,
    EventKind,
    Finding,
    FindingKind,
    FindingStatus,
    OutboxEvent,
    PageSnapshot,
    Policy,
    PolicyKind,
    RenderCheck,
    RenderStatus,
    Scan,
    ScanStatus,
    ScanTrigger,
    Script,
    ScriptDiscovery,
    ScriptFetchOutcome,
    ScriptKind,
    ScriptObservation,
    ScriptVersion,
    Severity,
    SnapshotOutcome,
    SriStatus,
    Webhook,
    WebhookDelivery,
    WebhookFormat,
    utcnow,
)
from script_sentinel.diff import Hunk, render_hunks
from script_sentinel.diff import render as render_diff
from script_sentinel.fetch import PageFetcher
from script_sentinel.headers import describe as describe_headers
from script_sentinel.ingest import ConsumeStats, ReportConsumer, Subscriber
from script_sentinel.kms import KeyService
from script_sentinel.sealing import Keyring, KeyringError
from script_sentinel.worker import TickStats, build_worker

app = typer.Typer(
    help="script-sentinel: integrity monitoring for the third-party scripts your pages load.",
    no_args_is_help=True,
    add_completion=False,
)
db_app = typer.Typer(help="Manage the database schema (Alembic migrations).", no_args_is_help=True)
app.add_typer(db_app, name="db")
sites_app = typer.Typer(help="Register and inspect monitored sites.", no_args_is_help=True)
app.add_typer(sites_app, name="sites")
pages_app = typer.Typer(help="Register the pages of a site that get scanned.", no_args_is_help=True)
app.add_typer(pages_app, name="pages")
scan_app = typer.Typer(help="Scan a site's pages and inspect past scans.", no_args_is_help=True)
app.add_typer(scan_app, name="scan")
scripts_app = typer.Typer(
    help="Inspect a site's script inventory and approve or reject scripts.", no_args_is_help=True
)
app.add_typer(scripts_app, name="scripts")
policies_app = typer.Typer(
    help="Authorize scripts in bulk: by origin, URL prefix or hash.", no_args_is_help=True
)
app.add_typer(policies_app, name="policies")
audit_app = typer.Typer(help="Read and verify the authorization audit trail.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")
findings_app = typer.Typer(
    help="Review what scans noticed: new, changed and suspicious scripts, with evidence.",
    no_args_is_help=True,
)
app.add_typer(findings_app, name="findings")
csp_app = typer.Typer(
    help="Load CSP violation reports, review the groups they form and their rolling "
    "aggregates, run the Kafka consumer, and build, compare and roll out a policy.",
    no_args_is_help=True,
)
app.add_typer(csp_app, name="csp")

# `sentinel scan run` exits with this when any page could not be inventoried...
EXIT_SCAN_INCOMPLETE = 3
# ...and with this, under --fail-on-unauthorized, when a payment page runs a script that
# isn't approved (it wins over EXIT_SCAN_INCOMPLETE)...
EXIT_UNAUTHORIZED = 4
# ...and with this, under --fail-on SEVERITY, when the scan raised a finding at least that
# severe (it wins over both). `sentinel inspect --fail-on` uses it for a verdict that severe.
EXIT_FINDINGS = 5

_RENDERER_OFF = (
    "note: SENTINEL_RENDERER is off, so scans keep the static inventory and record that "
    "rendering was unavailable; set SENTINEL_RENDERER=playwright to render pages"
)

DatabaseURL = Annotated[
    str | None,
    typer.Option("--url", help="Database URL. Defaults to SENTINEL_DATABASE_URL."),
]
JsonOutput = Annotated[bool, typer.Option("--json", help="Print JSON instead of text.")]
Actor = Annotated[
    str | None,
    typer.Option(
        "--actor",
        envvar="SENTINEL_ACTOR",
        help="Who is making the change, for the audit trail. Defaults to SENTINEL_ACTOR, "
        "then the login name.",
    ),
]


def _actor(actor: str | None) -> str:
    if actor:
        return actor
    try:
        return getpass.getuser()
    except (KeyError, OSError):  # pragma: no cover - no login name in some containers
        return "unknown"


def _url(url: str | None) -> str:
    return url or Settings().database_url


def _run[T](url: str | None, work: Callable[[AsyncSession], Awaitable[T]]) -> T:
    """Run ``work`` in one transaction, mapping domain errors to a clean exit."""

    async def main() -> T:
        engine = make_engine(_url(url))
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                return await work(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except sites.SiteError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2 if isinstance(exc, sites.ValidationError) else 1) from exc


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Bind address.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8080,
) -> None:  # pragma: no cover - thin wrapper around uvicorn
    """Run the HTTP API (settings come from SENTINEL_* environment variables)."""
    import uvicorn

    from script_sentinel.app import create_app
    from script_sentinel.telemetry import configure_tracing

    settings = Settings()
    keyring = _webhook_keyring(settings)  # a bad keyring stops here, with a clean message
    _triage_sign_in(settings, keyring)  # so does a half-configured identity provider
    provider = configure_tracing(settings)
    if settings.auth_mode == "off":
        typer.secho(
            "warning: SENTINEL_AUTH_MODE=off: the API accepts requests without a key",
            fg=typer.colors.YELLOW,
            err=True,
        )
    try:
        uvicorn.run(
            create_app(settings, webhook_keyring=keyring),
            host=host,
            port=port,
            log_level=settings.log_level,
        )
    finally:
        if provider is not None:
            provider.shutdown()


@db_app.command("upgrade")
def db_upgrade(
    revision: Annotated[str, typer.Argument(help="Target revision.")] = "head",
    url: DatabaseURL = None,
) -> None:
    """Apply migrations up to REVISION."""
    from script_sentinel.db import migrate

    migrate.upgrade(_url(url), revision)
    typer.echo(f"database upgraded to {revision}")


@db_app.command("downgrade")
def db_downgrade(
    revision: Annotated[str, typer.Argument(help="Target revision, e.g. 'base'.")],
    url: DatabaseURL = None,
) -> None:
    """Revert migrations down to REVISION."""
    from script_sentinel.db import migrate

    migrate.downgrade(_url(url), revision)
    typer.echo(f"database downgraded to {revision}")


@db_app.command("current")
def db_current(url: DatabaseURL = None) -> None:
    """Show the applied revision."""
    from script_sentinel.db import migrate

    migrate.current(_url(url))


@sites_app.command("add")
def sites_add(
    name: Annotated[str, typer.Argument(help="Short name, e.g. 'shop'.")],
    origins: Annotated[
        list[str],
        typer.Option(
            "--origin", "-o", help="Allowed origin (repeatable), e.g. https://shop.example.com."
        ),
    ],
    interval: Annotated[
        int | None,
        typer.Option("--interval-hours", min=1, max=168, help="Hours between scans."),
    ] = None,
    ignore_robots: Annotated[
        bool,
        typer.Option(
            "--ignore-robots",
            help="Don't ask robots.txt (for your own pages that it disallows for crawlers).",
        ),
    ] = False,
    render: Annotated[
        bool,
        typer.Option(
            "--render",
            help="Also load each page in a headless browser to inventory scripts added at "
            "runtime (needs SENTINEL_RENDERER).",
        ),
    ] = False,
    url: DatabaseURL = None,
) -> None:
    """Register a site and the origins its pages may be fetched from."""
    hours = interval or Settings().default_scan_interval_hours

    async def work(session: AsyncSession) -> None:
        site = await sites.create_site(
            session,
            name=name,
            allowed_origins=origins,
            scan_interval_hours=hours,
            respect_robots=not ignore_robots,
            render_pages=render,
        )
        typer.echo(
            f"added site {site.name}: {', '.join(site.allowed_origins)} "
            f"(scan every {site.scan_interval_hours}h"
            + ("" if site.respect_robots else ", robots.txt ignored")
            + (", pages rendered" if site.render_pages else "")
            + ")"
        )
        if site.render_pages and Settings().renderer == "off":
            typer.echo(_RENDERER_OFF, err=True)

    _run(url, work)


@sites_app.command("update")
def sites_update(
    name: str,
    interval: Annotated[
        int | None,
        typer.Option("--interval-hours", min=1, max=168, help="Hours between scans."),
    ] = None,
    robots: Annotated[
        bool | None,
        typer.Option(
            "--respect-robots/--ignore-robots", help="Whether scans ask robots.txt first."
        ),
    ] = None,
    render: Annotated[
        bool | None,
        typer.Option(
            "--render/--no-render",
            help="Whether scans also load pages in a headless browser.",
        ),
    ] = None,
    url: DatabaseURL = None,
) -> None:
    """Change a site's scan interval, robots.txt handling or rendering."""

    async def work(session: AsyncSession) -> None:
        site = await sites.update_site(
            session,
            name,
            scan_interval_hours=interval,
            respect_robots=robots,
            render_pages=render,
        )
        typer.echo(
            f"updated site {site.name}: scan every {site.scan_interval_hours}h, "
            f"robots.txt {'respected' if site.respect_robots else 'ignored'}, "
            f"pages {'rendered' if site.render_pages else 'not rendered'}"
        )
        if render and Settings().renderer == "off":
            typer.echo(_RENDERER_OFF, err=True)

    _run(url, work)


@sites_app.command("list")
def sites_list(as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List sites with their page counts."""

    async def work(session: AsyncSession) -> None:
        summaries = await sites.list_sites(session)
        if as_json:
            typer.echo(
                json.dumps(
                    [
                        {
                            "name": s.site.name,
                            "allowed_origins": s.site.allowed_origins,
                            "scan_interval_hours": s.site.scan_interval_hours,
                            "render_pages": s.site.render_pages,
                            "pages": s.page_count,
                            "payment_pages": s.payment_page_count,
                        }
                        for s in summaries
                    ],
                    indent=2,
                )
            )
            return
        if not summaries:
            typer.echo("no sites yet; add one with: sentinel sites add NAME --origin URL")
            return
        for s in summaries:
            typer.echo(
                f"{s.site.name:<20} pages={s.page_count:<4} payment={s.payment_page_count:<4} "
                f"every {s.site.scan_interval_hours}h  {', '.join(s.site.allowed_origins)}"
            )

    _run(url, work)


@sites_app.command("remove")
def sites_remove(
    name: str,
    yes: Annotated[bool, typer.Option("--yes", help="Don't ask for confirmation.")] = False,
    url: DatabaseURL = None,
) -> None:
    """Delete a site with its pages, inventory and findings."""
    if not yes:
        typer.confirm(f"delete site {name!r} and everything recorded for it?", abort=True)

    async def work(session: AsyncSession) -> None:
        await sites.delete_site(session, name)
        typer.echo(f"removed site {name}")

    _run(url, work)


@pages_app.command("add")
def pages_add(
    site: Annotated[str, typer.Argument(help="Site name.")],
    page_url: Annotated[str, typer.Argument(metavar="URL", help="Page URL on an allowed origin.")],
    label: Annotated[str | None, typer.Option(help="Short label, e.g. 'checkout'.")] = None,
    payment: Annotated[
        bool, typer.Option("--payment", help="Mark as a payment page (PCI DSS scope).")
    ] = False,
    url: DatabaseURL = None,
) -> None:
    """Register a page to scan."""

    async def work(session: AsyncSession) -> None:
        page = await sites.add_page(session, site, url=page_url, label=label, payment_page=payment)
        typer.echo(f"added page {page.url}" + (" (payment page)" if page.payment_page else ""))

    _run(url, work)


@pages_app.command("list")
def pages_list(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List the pages of a site."""

    async def work(session: AsyncSession) -> None:
        pages = await sites.list_pages(session, site)
        if as_json:
            typer.echo(
                json.dumps(
                    [
                        {"url": p.url, "label": p.label, "payment_page": p.payment_page}
                        for p in pages
                    ],
                    indent=2,
                )
            )
            return
        for p in pages:
            flag = "payment" if p.payment_page else "       "
            typer.echo(f"{flag}  {p.url}" + (f"  ({p.label})" if p.label else ""))

    _run(url, work)


@pages_app.command("remove")
def pages_remove(
    site: str, page_url: Annotated[str, typer.Argument(metavar="URL")], url: DatabaseURL = None
) -> None:
    """Stop scanning a page."""

    async def work(session: AsyncSession) -> None:
        await sites.remove_page(session, site, page_url)
        typer.echo(f"removed page {page_url}")

    _run(url, work)


_OUTCOME_LABEL = {
    SnapshotOutcome.OK: "ok",
    SnapshotOutcome.ROBOTS_DISALLOWED: "robots",
    SnapshotOutcome.REDIRECT_BLOCKED: "blocked",
    SnapshotOutcome.HTTP_ERROR: "http",
    SnapshotOutcome.NOT_HTML: "not-html",
    SnapshotOutcome.TOO_LARGE: "too-big",
    SnapshotOutcome.FETCH_ERROR: "error",
}


def _finding_json(finding: Finding, *, detail: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(finding.id),
        "kind": finding.kind,
        "severity": finding.severity.value,
        "status": finding.status.value,
        "title": finding.title,
        "locator": finding.locator,
        "script_id": str(finding.script_id) if finding.script_id else None,
        "version_id": str(finding.version_id) if finding.version_id else None,
        "previous_version_id": (
            str(finding.previous_version_id) if finding.previous_version_id else None
        ),
        "scan_id": str(finding.scan_id) if finding.scan_id else None,
        "reasons": finding.detail.get("reasons", []),
        "created_at": finding.created_at.isoformat(),
        "status_changed_at": (
            finding.status_changed_at.isoformat() if finding.status_changed_at else None
        ),
        "status_changed_by": finding.status_changed_by,
        "status_note": finding.status_note,
    }
    if detail:
        out["detail"] = finding.detail
    return out


def _scan_json(scan: Scan, site_name: str, raised: list[Finding]) -> dict[str, Any]:
    return {
        "id": str(scan.id),
        "site": site_name,
        "status": scan.status.value,
        "trigger": scan.trigger.value,
        "started_at": scan.started_at.isoformat(),
        "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
        "pages": {
            "total": scan.pages_total,
            "ok": scan.pages_ok,
            "skipped": scan.pages_skipped,
            "failed": scan.pages_failed,
        },
        "scripts": {
            "seen": scan.scripts_seen,
            "new": scan.scripts_new,
            "fetched": scan.scripts_fetched,
            "fetch_failed": scan.scripts_fetch_failed,
            "versions_new": scan.versions_new,
            "changed": scan.scripts_changed,
        },
        "authorization": {
            "approved": scan.scripts_approved,
            "pending": scan.scripts_pending,
            "rejected": scan.scripts_rejected,
        },
        "snapshots": [_snapshot_json(snap) for snap in scan.snapshots],
        "script_fetches": [
            {
                "url": f.url,
                "outcome": f.outcome.value,
                "http_status": f.http_status,
                "final_url": f.final_url,
                "content_type": f.content_type,
                "size_bytes": f.size_bytes,
                "error": f.error,
                "sha384": f.version.sha384 if f.version else None,
                "sri": f.version.sri if f.version else None,
                "new_version": f.new_version,
                "render_check": f.render_check.value if f.render_check else None,
                "rendered_sha384": f.rendered_sha384,
                "rendered_version_id": (
                    str(f.rendered_version_id) if f.rendered_version_id else None
                ),
            }
            for f in scan.script_fetches
        ],
        "findings": [_finding_json(f) for f in raised],
    }


def _snapshot_json(snap: PageSnapshot) -> dict[str, Any]:
    return {
        "url": snap.url,
        "payment_page": snap.payment_page,
        "outcome": snap.outcome.value,
        "final_url": snap.final_url,
        "http_status": snap.http_status,
        "elapsed_ms": snap.elapsed_ms,
        "error": snap.error,
        "warnings": snap.warnings,
        "security_headers": snap.security_headers,
        "meta_csp": snap.meta_csp,
        "render": None
        if snap.render_status is None
        else {
            "status": snap.render_status.value,
            "error": snap.render_error,
            "elapsed_ms": snap.render_ms,
            "scripts_added": snap.rendered_script_count,
        },
        "scripts": [
            {
                "position": obs.position,
                "kind": obs.script.kind.value,
                "locator": obs.script.locator,
                "type": obs.script_type.value,
                "integrity": obs.integrity,
                "has_nonce": obs.nonce_digest is not None,
                "inline_sha384": obs.inline_sha384,
                "sha384": obs.version.sha384 if obs.version else None,
                "sri": obs.version.sri if obs.version else None,
                "sri_status": obs.sri_status.value if obs.sri_status else None,
                "authorization_status": (
                    obs.authorization_status.value if obs.authorization_status else None
                ),
                "discovery": obs.discovery.value,
                "loaded_by": obs.initiator,
                "detached": obs.detached,
            }
            for obs in snap.observations
        ],
    }


_SRI_LABEL = {
    SriStatus.MATCH: "integrity ok",
    SriStatus.MISMATCH: "INTEGRITY MISMATCH",
    SriStatus.NO_SUPPORTED_HASH: "integrity unusable",
    SriStatus.UNVERIFIED: "integrity unverified",
}


@dataclass(frozen=True, slots=True)
class _Changes:
    """What a scan noticed: scripts it saw first, and scripts serving a different body."""

    new_locators: set[str] = field(default_factory=set)
    changed_scripts: set[uuid.UUID] = field(default_factory=set)

    @classmethod
    def of(cls, raised: list[Finding], new_locators: set[str] | None = None) -> _Changes:
        return cls(
            new_locators if new_locators is not None else set(),
            {
                f.script_id
                for f in raised
                if f.script_id is not None
                and f.kind in (FindingKind.SCRIPT_CHANGED, FindingKind.SCRIPT_REFORMATTED)
            },
        )


def _short(sri: str, width: int = 22) -> str:
    return sri if len(sri) <= width else sri[:width] + "…"


def _observation_line(
    obs: ScriptObservation, failed: dict[uuid.UUID, str], changes: _Changes
) -> str:
    if obs.script.locator in changes.new_locators:
        marker = "+"
    elif obs.script_id in changes.changed_scripts:
        marker = "~"
    elif obs.script_id in failed:
        marker = "!"
    else:
        marker = " "
    extras = [obs.script_type.value]
    if obs.discovery is not ScriptDiscovery.STATIC:
        extras.append(obs.discovery.value)
    if obs.detached:
        extras.append("REMOVED ITS ELEMENT")
    if obs.authorization_status is not None:
        extras.append(obs.authorization_status.value)
    if obs.sri_status is not None:
        extras.append(_SRI_LABEL[obs.sri_status])
    elif obs.integrity:
        extras.append("integrity")
    if obs.nonce_digest:
        extras.append("nonce")
    if obs.script_id in failed:
        extras.append(f"not fetched: {failed[obs.script_id]}")
    body = f"  {_short(obs.version.sri)}" if obs.version else ""
    line = f"      {marker} {obs.script.locator}  ({', '.join(extras)}){body}"
    if obs.initiator:
        line += f"\n          loaded by {obs.initiator}"
    return line


_SEVERITY_COLOR = {
    Severity.INFO: None,
    Severity.LOW: None,
    Severity.MEDIUM: typer.colors.YELLOW,
    Severity.HIGH: typer.colors.RED,
    Severity.CRITICAL: typer.colors.RED,
}


def _finding_line(finding: Finding, *, with_id: bool = False) -> None:
    ident = f"{finding.id}  " if with_id else ""
    typer.secho(
        f"  {finding.severity.value.upper():<8} {ident}{finding.title}",
        fg=_SEVERITY_COLOR[finding.severity],
        bold=finding.severity is Severity.CRITICAL,
    )
    typer.echo(f"           {'; '.join(finding.detail.get('reasons', []))}")


def _print_findings(raised: list[Finding]) -> None:
    if not raised:
        return
    typer.echo(f"findings: {len(raised)} (review with: sentinel findings show ID)")
    for finding in raised:
        _finding_line(finding, with_id=True)


def _print_scan(scan: Scan, site_name: str, changes: _Changes) -> None:
    elapsed = (
        f" in {(scan.finished_at - scan.started_at).total_seconds():.2f}s"
        if scan.finished_at
        else ""
    )
    parts = [f"{scan.pages_ok} ok"]
    if scan.pages_skipped:
        parts.append(f"{scan.pages_skipped} skipped")
    if scan.pages_failed:
        parts.append(f"{scan.pages_failed} failed")
    typer.echo(
        f"scan {scan.id} of {site_name}: {scan.status.value}{elapsed} "
        f"({scan.pages_total} pages: {', '.join(parts)})"
    )
    failed = {
        f.script_id: f.error or f.outcome.value
        for f in scan.script_fetches
        if f.outcome is not ScriptFetchOutcome.OK
    }
    mismatched = 0
    for snap in scan.snapshots:
        label = _OUTCOME_LABEL[snap.outcome]
        flag = " [payment]" if snap.payment_page else ""
        if snap.outcome is SnapshotOutcome.OK:
            fresh = sum(1 for o in snap.observations if o.script.locator in changes.new_locators)
            typer.echo(
                f"  {label:<8} {snap.url}{flag}  {snap.http_status}  "
                f"{len(snap.observations)} scripts" + (f" ({fresh} new)" if fresh else "")
            )
            typer.echo(f"      headers: {describe_headers(snap.security_headers, snap.meta_csp)}")
            if snap.render_status is RenderStatus.OK:
                typer.echo(
                    f"      rendered in {snap.render_ms} ms: "
                    f"{snap.rendered_script_count} scripts only the running page had"
                )
            elif snap.render_status is not None:
                typer.echo(f"      rendering {snap.render_status.value}: {snap.render_error}")
            for obs in snap.observations:
                typer.echo(_observation_line(obs, failed, changes))
                mismatched += obs.sri_status is SriStatus.MISMATCH
            for warning in snap.warnings:
                typer.echo(f"      ! {warning}")
        else:
            typer.echo(f"  {label:<8} {snap.url}{flag}  {snap.error}")
    typer.echo(f"inventory: {scan.scripts_seen} scripts seen, {scan.scripts_new} new")
    typer.echo(
        f"authorization: {scan.scripts_approved} approved, {scan.scripts_pending} pending, "
        f"{scan.scripts_rejected} rejected"
    )
    typer.echo(
        f"bodies: {scan.scripts_fetched} external fetched, {scan.scripts_fetch_failed} failed; "
        f"{scan.versions_new} new versions, {scan.scripts_changed} scripts changed"
    )
    checks = Counter(f.render_check for f in scan.script_fetches if f.render_check)
    if checks:
        typer.echo(
            "browser vs fetcher: "
            + ", ".join(f"{checks[c]} {c.value}" for c in RenderCheck if checks[c])
        )
    skipped_payment = [
        s.url
        for s in scan.snapshots
        if s.payment_page and s.outcome is SnapshotOutcome.ROBOTS_DISALLOWED
    ]
    if skipped_payment:
        typer.secho(
            "warning: robots.txt kept payment pages out of this scan; if they are your own "
            f"pages, run: sentinel sites update {site_name} --ignore-robots",
            fg=typer.colors.YELLOW,
            err=True,
        )
    if mismatched:
        typer.secho(
            f"warning: {mismatched} script tags fail their integrity check; "
            "browsers will refuse to run them",
            fg=typer.colors.YELLOW,
            err=True,
        )
    if failed:
        typer.secho(
            f"warning: {len(failed)} external scripts could not be fetched, so their "
            "integrity was not checked this scan",
            fg=typer.colors.YELLOW,
            err=True,
        )
    if checks[RenderCheck.DIFFERS]:
        typer.secho(
            f"warning: {checks[RenderCheck.DIFFERS]} scripts served the rendering browser a "
            "different body than a direct download, which got the same body twice "
            f"(possible cloaking); see: sentinel findings list {site_name}",
            fg=typer.colors.YELLOW,
            err=True,
        )
    unauthorized = _unauthorized_on_payment_pages(scan)
    if unauthorized:
        typer.secho(
            f"warning: payment pages run {len(unauthorized)} scripts that are not approved "
            f"(PCI DSS 6.4.3); review them with: sentinel scripts list {site_name}",
            fg=typer.colors.YELLOW,
            err=True,
        )


def _unauthorized_on_payment_pages(scan: Scan) -> set[str]:
    return {
        obs.script.locator
        for snap in scan.snapshots
        if snap.payment_page
        for obs in snap.observations
        if obs.authorization_status not in (None, AuthorizationStatus.APPROVED)
    }


@scan_app.command("run")
def scan_run(
    site: Annotated[str, typer.Argument(help="Site name.")],
    fail_on_unauthorized: Annotated[
        bool,
        typer.Option(
            "--fail-on-unauthorized",
            help="Exit 4 when a payment page runs a script that isn't approved.",
        ),
    ] = False,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit 5 when the scan raises a finding at least this severe.",
            case_sensitive=False,
        ),
    ] = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Fetch every page of SITE now, record its scripts and print what was found.

    Exits 3 when any page could not be inventoried, 4 with --fail-on-unauthorized when a
    payment page runs a script that isn't approved, and 5 with --fail-on SEVERITY when the
    scan raised a finding at least that severe (5 wins over 4, and 4 over 3).
    """
    settings = Settings()

    async def work(session: AsyncSession) -> tuple[Scan, str, list[Finding], _Changes]:
        known = await scanner.list_scripts(session, site)
        before = {s.locator for s in known}
        renderer = settings.make_renderer()
        try:
            async with PageFetcher(
                settings.fetch_limits(), address_guard=settings.address_guard()
            ) as fetcher:
                scan = await scanner.scan_site(
                    session,
                    site,
                    fetcher,
                    trigger=ScanTrigger.CLI,
                    renderer=renderer,
                    concurrency=settings.scan_concurrency,
                )
        finally:
            if renderer is not None:
                await renderer.aclose()
        detailed, name = await scanner.get_scan(session, scan.id)
        after = {s.locator for s in await scanner.list_scripts(session, site)}
        raised = await findings.scan_findings(session, scan.id)
        return detailed, name, raised, _Changes.of(raised, after - before)

    scan, name, raised, changes = _run(url, work)
    if as_json:
        typer.echo(json.dumps(_scan_json(scan, name, raised), indent=2))
    else:
        _print_scan(scan, name, changes)
        _print_findings(raised)
    if fail_on is not None and findings.any_at_least(raised, fail_on):
        raise typer.Exit(code=EXIT_FINDINGS)
    if fail_on_unauthorized and _unauthorized_on_payment_pages(scan):
        raise typer.Exit(code=EXIT_UNAUTHORIZED)
    if scan.status is not ScanStatus.COMPLETED:
        raise typer.Exit(code=EXIT_SCAN_INCOMPLETE)


@scan_app.command("list")
def scan_list(
    site: str,
    limit: Annotated[int, typer.Option(min=1, max=200, help="How many scans.")] = 20,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List recent scans of a site, newest first."""

    async def work(session: AsyncSession) -> list[Scan]:
        return await scanner.list_scans(session, site, limit=limit)

    scans = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                [
                    {
                        "id": str(s.id),
                        "status": s.status.value,
                        "trigger": s.trigger.value,
                        "started_at": s.started_at.isoformat(),
                        "pages_ok": s.pages_ok,
                        "pages_skipped": s.pages_skipped,
                        "pages_failed": s.pages_failed,
                        "scripts_seen": s.scripts_seen,
                        "scripts_new": s.scripts_new,
                    }
                    for s in scans
                ],
                indent=2,
            )
        )
        return
    if not scans:
        typer.echo(f"no scans of {site} yet; run one with: sentinel scan run {site}")
        return
    for s in scans:
        typer.echo(
            f"{s.started_at:%Y-%m-%d %H:%M:%S}Z  {s.id}  {s.status.value:<9} {s.trigger.value:<8} "
            f"pages ok={s.pages_ok} skipped={s.pages_skipped} failed={s.pages_failed}  "
            f"scripts={s.scripts_seen} new={s.scripts_new}"
        )


@scan_app.command("show")
def scan_show(
    scan_id: Annotated[str, typer.Argument(metavar="SCAN_ID")],
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show one scan with every page and script it saw."""
    try:
        parsed = uuid.UUID(scan_id)
    except ValueError:
        typer.secho(f"error: {scan_id!r} is not a scan id", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None

    async def work(session: AsyncSession) -> tuple[Scan, str, list[Finding]]:
        scan, name = await scanner.get_scan(session, parsed)
        return scan, name, await findings.scan_findings(session, parsed)

    scan, name, raised = _run(url, work)
    if as_json:
        typer.echo(json.dumps(_scan_json(scan, name, raised), indent=2))
    else:
        _print_scan(scan, name, _Changes.of(raised))
        _print_findings(raised)


def _version_json(version: ScriptVersion) -> dict[str, Any]:
    return {
        "id": str(version.id),
        "sha384": version.sha384,
        "normalized_sha384": version.normalized_sha384,
        "sri": version.sri,
        "size_bytes": version.size_bytes,
        "first_seen_at": version.first_seen_at.isoformat(),
        "last_seen_at": version.last_seen_at.isoformat(),
        "approved_at": version.approved_at.isoformat() if version.approved_at else None,
        "approved_by": version.approved_by,
    }


def _script_json(script: Script, history: list[ScriptVersion]) -> dict[str, Any]:
    return {
        "id": str(script.id),
        "kind": script.kind.value,
        "locator": script.locator,
        "status": script.status.value,
        "status_reason": script.status_reason,
        "policy_id": str(script.policy_id) if script.policy_id else None,
        "decision": script.decision.value if script.decision else None,
        "approval_scope": script.approval_scope.value if script.approval_scope else None,
        "justification": script.justification,
        "decided_by": script.decided_by,
        "first_seen_at": script.first_seen_at.isoformat(),
        "last_seen_at": script.last_seen_at.isoformat(),
        "version_count": len(history),
        "current_sri": history[0].sri if history else None,
    }


@scripts_app.command("list")
def scripts_list(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List every script ever seen on a site, with its status and current SRI value."""

    async def work(session: AsyncSession) -> list[dict[str, Any]]:
        scripts = await scanner.list_scripts(session, site)
        by_script = await versions.versions_by_script(session, [s.id for s in scripts])
        return [_script_json(s, by_script[s.id]) for s in scripts]

    scripts = _run(url, work)
    if as_json:
        typer.echo(json.dumps(scripts, indent=2))
        return
    if not scripts:
        typer.echo(f"no scripts recorded for {site} yet; run: sentinel scan run {site}")
        return
    for s in scripts:
        sri = _short(s["current_sri"]) if s["current_sri"] else "(no body yet)"
        count = f"v{s['version_count']}"
        typer.echo(f"{s['status']:<9} {s['kind']:<9} {count:<4} {sri:<25} {s['locator']}")


@scripts_app.command("show")
def scripts_show(
    site: str,
    locator: Annotated[str, typer.Argument(help="The script's src URL, or PAGE#inline-N.")],
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show a script's version history, with the SRI value (or CSP hash) of each body."""

    async def work(session: AsyncSession) -> tuple[Script, list[ScriptVersion]]:
        script = await versions.find_script(session, site, locator)
        history = (await versions.versions_by_script(session, [script.id]))[script.id]
        return script, history

    script, history = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                {**_script_json(script, history), "versions": [_version_json(v) for v in history]},
                indent=2,
            )
        )
        return
    typer.echo(f"{script.locator}")
    typer.echo(f"  kind: {script.kind.value}   status: {script.status.value}")
    if script.status_reason:
        typer.echo(f"  why: {script.status_reason}")
    if script.decision is not None and script.decided_at is not None:
        scope = f", {script.approval_scope.value}" if script.approval_scope else ""
        typer.echo(
            f"  decision: {script.decision.value}{scope} by {script.decided_by} "
            f"at {script.decided_at:%Y-%m-%d %H:%M:%S}Z"
        )
        typer.echo(f"  justification: {script.justification}")
    typer.echo(
        f"  seen: {script.first_seen_at:%Y-%m-%d %H:%M:%S}Z .. "
        f"{script.last_seen_at:%Y-%m-%d %H:%M:%S}Z"
    )
    if not history:
        typer.echo("  no body recorded yet (the script could not be fetched)")
        return
    typer.echo(f"  versions ({len(history)}, most recently seen first):")
    for version in history:
        approved = f"  approved by {version.approved_by}" if version.approved_by else ""
        typer.echo(
            f"    {version.last_seen_at:%Y-%m-%d %H:%M:%S}Z  {version.size_bytes:>8} bytes  "
            f"{version.sri}{approved}"
        )
    current = history[0]
    if script.kind is ScriptKind.EXTERNAL:
        typer.echo("  pin the current body with:")
        typer.echo(
            f'    <script src="{script.locator}" integrity="{current.sri}" '
            'crossorigin="anonymous"></script>'
        )
    else:
        typer.echo(f"  CSP hash source for the current body: '{current.sri}'")


Locator = Annotated[str, typer.Argument(help="The script's src URL, or PAGE#inline-N.")]


def _print_analysis(detail: dict[str, Any], hunks_text: str) -> None:
    size, ent, tokens = detail["size"], detail["entropy"], detail["tokens"]
    entropy_delta = round(ent["delta"], 2) or 0.0  # never "-0.00"
    typer.echo(
        f"  size: {size['old']} -> {size['new']} bytes ({size['delta']:+d})   "
        f"entropy: {ent['old']:.2f} -> {ent['new']:.2f} bits/char ({entropy_delta:+.2f})"
    )
    typer.echo(
        f"  tokens: -{tokens['removed']} +{tokens['added']} of {tokens['old']} -> "
        f"{tokens['new']} (similarity {tokens['similarity']:.0%})"
        + ("  [coarse: parts compared whole]" if detail.get("coarse") else "")
    )
    for label, key in (
        ("new hosts", "hosts_added"),
        ("hosts no longer referenced", "hosts_removed"),
        ("new URLs", "urls_added"),
    ):
        if detail.get(key):
            typer.echo(f"  {label}: {', '.join(detail[key][:10])}")
    if hunks_text:
        typer.echo(hunks_text)


def _print_verdicts(verdicts: Sequence[dict[str, Any]]) -> None:
    if not verdicts:
        typer.echo("  verdicts: none")
        return
    typer.echo("  verdicts:")
    for verdict in verdicts:
        severity = Severity(verdict["severity"])
        typer.secho(
            f"    {severity.value.upper():<8} {verdict['rule']}: {verdict['reason']}",
            fg=_SEVERITY_COLOR[severity],
            bold=severity is Severity.CRITICAL,
        )


def _print_signals(signals: Sequence[dict[str, Any]], label: str = "signals") -> None:
    if not signals:
        return
    typer.echo(f"  {label} ({len(signals)}):")
    for signal in signals:
        where = f"  [{signal['destination']}]" if signal.get("destination") else ""
        count = f"  x{signal['count']}" if signal.get("count", 1) > 1 else ""
        typer.echo(f"    {signal['rule']}  {signal['key']}{where}{count}")
        typer.echo(f"      {signal['evidence']}")


def _print_report(report: dict[str, Any], verdicts: Sequence[dict[str, Any]]) -> None:
    _print_verdicts(verdicts)
    _print_signals(report["signals"])
    if report["hidden_hosts"]:
        typer.echo(f"  hidden hosts: {', '.join(report['hidden_hosts'])}")
    if report["truncated"]:
        typer.echo(f"  (only the first {heuristics.MAX_SIGNAL_KEYS} distinct signals were kept)")


@app.command("inspect")
def inspect_file(
    path: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, readable=True, help="A .js file.")
    ],
    script_host: Annotated[
        str | None,
        typer.Option(help="The host the script is served from; sending data there is fine."),
    ] = None,
    site_host: Annotated[
        list[str] | None,
        typer.Option(help="A host of the site itself (repeatable); also fine to send to."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit 5 when a verdict is at least this severe.",
            case_sensitive=False,
        ),
    ] = None,
    as_json: JsonOutput = False,
) -> None:
    """Run the skimmer heuristics on a local file. Needs no database.

    Useful on a vendor script before you approve it, or on your own bundles in CI.
    """
    text = versions.decode_script(path.read_bytes())
    context = heuristics.Context(
        script_host=script_host.lower() if script_host else None,
        site_hosts=frozenset(h.lower() for h in site_host or ()),
    )
    report, verdicts = findings.inspect_body(text, context)
    worst = heuristics.worst(verdicts)
    verdict_dicts = [v.to_dict() for v in verdicts]
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "path": str(path),
                    **report.to_dict(),
                    "verdicts": verdict_dicts,
                    "worst": worst.value if worst else None,
                },
                indent=2,
            )
        )
    else:
        typer.echo(str(path))
        _print_report(report.to_dict(), verdict_dicts)
    if fail_on is not None and worst is not None and severity_at_least(worst, fail_on):
        raise typer.Exit(code=EXIT_FINDINGS)


@scripts_app.command("inspect")
def scripts_inspect(
    site: str,
    locator: Locator,
    version_ref: Annotated[
        str | None,
        typer.Option(
            "--version", help="Version id, or a SHA-384 or SRI prefix. Default: the latest."
        ),
    ] = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Run the skimmer heuristics on a script's stored body (read-only).

    Shows everything the code does, not only what a change added: handy for scripts that
    were inventoried before a change ever raised a finding.
    """

    async def work(session: AsyncSession) -> versions.VersionInspection:
        script = await versions.find_script(session, site, locator)
        return await versions.inspect_version(session, site, script.id, ref=version_ref)

    result = _run(url, work)
    report = result.report.to_dict()
    verdict_dicts = [v.to_dict() for v in result.verdicts]
    worst = heuristics.worst(result.verdicts)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "locator": result.script.locator,
                    "version": _version_json(result.version),
                    "context": {
                        "script_host": result.context.script_host,
                        "site_hosts": sorted(result.context.site_hosts),
                    },
                    **report,
                    "verdicts": verdict_dicts,
                    "worst": worst.value if worst else None,
                },
                indent=2,
            )
        )
        return
    typer.echo(result.script.locator)
    typer.echo(
        f"  version {result.version.sri}  "
        f"(first seen {result.version.first_seen_at:%Y-%m-%d %H:%M}Z)"
    )
    own = sorted(result.context.trusted)
    typer.echo(f"  its own hosts: {', '.join(own) if own else '(none)'}")
    _print_report(report, verdict_dicts)


@scripts_app.command("diff")
def scripts_diff(
    site: str,
    locator: Locator,
    from_ref: Annotated[
        str | None,
        typer.Option(
            "--from", help="Version id, or a SHA-384 or SRI prefix. Default: the one before."
        ),
    ] = None,
    to_ref: Annotated[
        str | None,
        typer.Option("--to", help="Version id, or a SHA-384 or SRI prefix. Default: the latest."),
    ] = None,
    max_hunks: Annotated[int, typer.Option(min=1, help="Hunks to print.")] = 20,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show the token diff between two versions of a script.

    Comments and whitespace are ignored, so a minified one-line bundle diffs down to the
    tokens that changed.
    """

    async def work(session: AsyncSession) -> versions.VersionDiff:
        script = await versions.find_script(session, site, locator)
        return await versions.diff_versions(
            session, site, script.id, from_ref=from_ref, to_ref=to_ref
        )

    result = _run(url, work)
    detail: dict[str, Any] = result.analysis.to_dict(max_hunks=max_hunks)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "locator": result.script.locator,
                    "from": _version_json(result.old),
                    "to": _version_json(result.new),
                    **detail,
                },
                indent=2,
            )
        )
        return
    typer.echo(result.script.locator)
    typer.echo(f"  from {result.old.sri}  (first seen {result.old.first_seen_at:%Y-%m-%d %H:%M}Z)")
    typer.echo(f"  to   {result.new.sri}  (first seen {result.new.first_seen_at:%Y-%m-%d %H:%M}Z)")
    if result.analysis.diff.identical:
        typer.echo("  same code: only comments or whitespace differ")
    _print_analysis(detail, render_diff(result.analysis.diff, max_hunks=max_hunks))
    if detail["verdicts"] or detail["signals_added"]:
        _print_verdicts(detail["verdicts"])
        _print_signals(detail["signals_added"], "new signals")


def _decision(
    site: str,
    locator: str,
    url: str | None,
    decide: Callable[[AsyncSession, uuid.UUID], Awaitable[Script]],
) -> None:
    async def work(session: AsyncSession) -> Script:
        script = await versions.find_script(session, site, locator)
        return await decide(session, script.id)

    script = _run(url, work)
    typer.echo(f"{script.status.value}: {script.locator}")
    typer.echo(f"  why: {script.status_reason}")


@scripts_app.command("approve")
def scripts_approve(
    site: str,
    locator: Locator,
    justification: Annotated[
        str,
        typer.Option("--justification", "-j", help="Why the script is necessary (PCI DSS 6.4.3)."),
    ],
    any_version: Annotated[
        bool,
        typer.Option(
            "--any-version",
            help="Approve whatever the vendor serves, not just the current body.",
        ),
    ] = False,
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Approve a script. By default the approval is pinned to the bodies it serves now."""
    scope = ApprovalScope.ANY_VERSION if any_version else ApprovalScope.PINNED
    _decision(
        site,
        locator,
        url,
        lambda session, script_id: authorization.approve_script(
            session,
            site,
            script_id,
            actor=_actor(actor),
            justification=justification,
            scope=scope,
        ),
    )


@scripts_app.command("reject")
def scripts_reject(
    site: str,
    locator: Locator,
    reason: Annotated[str, typer.Option("--reason", "-r", help="Why it must not run.")],
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Reject a script. A rejection overrides every policy."""
    _decision(
        site,
        locator,
        url,
        lambda session, script_id: authorization.reject_script(
            session, site, script_id, actor=_actor(actor), reason=reason
        ),
    )


@scripts_app.command("reset")
def scripts_reset(
    site: str,
    locator: Locator,
    reason: Annotated[str, typer.Option("--reason", "-r", help="Why the decision goes.")],
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Withdraw the decision about a script, so policies alone decide its status."""
    _decision(
        site,
        locator,
        url,
        lambda session, script_id: authorization.reset_script(
            session, site, script_id, actor=_actor(actor), reason=reason
        ),
    )


def _policy_json(policy: Policy) -> dict[str, Any]:
    return {
        "id": str(policy.id),
        "kind": policy.kind.value,
        "match": policy.match,
        "change": policy.change.value,
        "ignore_query": list(policy.ignore_query),
        "justification": policy.justification,
        "created_by": policy.created_by,
        "created_at": policy.created_at.isoformat(),
    }


def _changes_json(changes: list[authorization.Change]) -> list[dict[str, Any]]:
    return [
        {
            "locator": c.script.locator,
            "from_status": c.from_status.value if c.from_status else None,
            "to_status": c.to_status.value,
        }
        for c in changes
    ]


def _print_changes(changes: list[authorization.Change]) -> None:
    for c in changes:
        before = c.from_status.value if c.from_status else "new"
        typer.echo(
            f"  {before} -> {c.to_status.value}: {c.script.locator}  ({c.script.status_reason})"
        )
    if not changes:
        typer.echo("  no script changed status")


@policies_app.command("add")
def policies_add(
    site: str,
    justification: Annotated[
        str, typer.Option("--justification", "-j", help="Why these scripts are acceptable.")
    ],
    origin: Annotated[
        str | None, typer.Option("--origin", help="Every external script from this origin.")
    ] = None,
    prefix: Annotated[
        str | None,
        typer.Option("--prefix", help="Every external script under this URL prefix."),
    ] = None,
    sha384: Annotated[
        str | None,
        typer.Option("--hash", help="Any body with this SHA-384 (hex or sha384-<base64>)."),
    ] = None,
    expected_to_change: Annotated[
        bool,
        typer.Option(
            "--expected-to-change",
            help="Accept every body. Without it the first body seen is pinned.",
        ),
    ] = False,
    ignore_query: Annotated[
        list[str] | None,
        typer.Option(
            "--ignore-query",
            help="Query parameter to drop from matching URLs, e.g. a cache buster "
            "(repeatable; '*' drops the whole query).",
        ),
    ] = None,
    actor: Actor = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Add a policy and re-evaluate the site's scripts under it."""
    given = [
        (k, v)
        for k, v in (
            (PolicyKind.ORIGIN, origin),
            (PolicyKind.PREFIX, prefix),
            (PolicyKind.HASH, sha384),
        )
        if v is not None
    ]
    if len(given) != 1:
        typer.secho(
            "error: give exactly one of --origin, --prefix or --hash", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=2)
    kind, match = given[0]
    change = ChangePolicy.EXPECTED_TO_CHANGE if expected_to_change else ChangePolicy.PINNED

    async def work(session: AsyncSession) -> tuple[Policy, list[authorization.Change]]:
        return await authorization.create_policy(
            session,
            site,
            kind=kind,
            match=match,
            change=change,
            ignore_query=ignore_query or [],
            justification=justification,
            actor=_actor(actor),
        )

    policy, changes = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                {"policy": _policy_json(policy), "scripts_changed": _changes_json(changes)},
                indent=2,
            )
        )
        return
    typer.echo(f"added policy {policy.id}: {authorization.describe_policy(policy)}")
    _print_changes(changes)


@policies_app.command("list")
def policies_list(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List a site's policies, oldest first."""

    async def work(session: AsyncSession) -> list[Policy]:
        return await authorization.list_policies(session, site)

    policies = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_policy_json(p) for p in policies], indent=2))
        return
    if not policies:
        typer.echo(f"no policies for {site}; add one with: sentinel policies add {site} --help")
        return
    for p in policies:
        query = f"  ignore query: {', '.join(p.ignore_query)}" if p.ignore_query else ""
        typer.echo(f"{p.id}  {p.kind.value:<6} {p.change.value:<18} {p.match}{query}")
        typer.echo(f"    {p.justification} ({p.created_by}, {p.created_at:%Y-%m-%d})")


@policies_app.command("remove")
def policies_remove(
    site: str,
    policy_id: Annotated[str, typer.Argument(metavar="POLICY_ID")],
    reason: Annotated[str, typer.Option("--reason", "-r", help="Why the policy goes.")],
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Remove a policy and re-evaluate the scripts it covered."""
    try:
        parsed = uuid.UUID(policy_id)
    except ValueError:
        typer.secho(f"error: {policy_id!r} is not a policy id", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None

    async def work(session: AsyncSession) -> list[authorization.Change]:
        return await authorization.remove_policy(
            session, site, parsed, actor=_actor(actor), reason=reason
        )

    changes = _run(url, work)
    typer.echo(f"removed policy {parsed}")
    _print_changes(changes)


def _event_json(event: AuthorizationEvent) -> dict[str, Any]:
    return {
        "seq": event.seq,
        "action": event.action,
        "actor": event.actor,
        "locator": event.locator,
        "script_id": str(event.script_id) if event.script_id else None,
        "policy_id": str(event.policy_id) if event.policy_id else None,
        "from_status": event.from_status,
        "to_status": event.to_status,
        "reason": event.reason,
        "detail": event.detail,
        "created_at": event.created_at.isoformat(),
        "prev_hash": event.prev_hash,
        "hash": event.hash,
    }


@audit_app.command("list")
def audit_list(
    site: str,
    locator: Annotated[
        str | None, typer.Option("--script", help="Only events about this script.")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=1000, help="How many events.")] = 50,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show the authorization audit trail of a site, newest first."""

    async def work(session: AsyncSession) -> list[AuthorizationEvent]:
        found = await sites.get_site(session, site)
        script_id = (await versions.find_script(session, site, locator)).id if locator else None
        return await audit.list_events(session, found.id, script_id=script_id, limit=limit)

    events = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_event_json(e) for e in events], indent=2))
        return
    if not events:
        typer.echo(f"no audit events for {site} yet")
        return
    for e in events:
        move = f"{e.from_status or 'new'} -> {e.to_status}" if e.to_status else ""
        subject = e.locator or (
            f"{e.detail.get('kind')} {e.detail.get('match')}" if e.policy_id else ""
        )
        typer.echo(
            f"#{e.seq:<4} {e.created_at:%Y-%m-%d %H:%M:%S}Z  {e.action:<21} {e.actor:<16} "
            f"{move:<21} {subject}"
        )
        if e.reason:
            typer.echo(f"      {e.reason}")


@audit_app.command("verify")
def audit_verify(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Recompute the audit trail's hash chain. Exits 1 when it is broken."""

    async def work(session: AsyncSession) -> audit.ChainReport:
        found = await sites.get_site(session, site)
        return await audit.verify_chain(session, found.id)

    report = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "site": site,
                    "ok": report.ok,
                    "events": report.events,
                    "head_hash": report.head_hash,
                    "first_bad_seq": report.first_bad_seq,
                    "problem": report.problem,
                },
                indent=2,
            )
        )
    elif report.ok:
        typer.echo(
            f"audit trail of {site} is intact: {report.events} events, head {report.head_hash}"
        )
    else:
        typer.secho(
            f"audit trail of {site} is BROKEN at event {report.first_bad_seq}: {report.problem} "
            f"({report.events} events verified before it)",
            fg=typer.colors.RED,
            err=True,
        )
    if not report.ok:
        raise typer.Exit(code=1)


def _finding_id(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        typer.secho(f"error: {value!r} is not a finding id", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None


@findings_app.command("list")
def findings_list(
    site: str,
    status: Annotated[
        FindingStatus | None,
        typer.Option(help="Only findings with this status.", case_sensitive=False),
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option("--min-severity", help="Only this severe or worse.", case_sensitive=False),
    ] = None,
    locator: Annotated[
        str | None, typer.Option("--script", help="Only findings about this script.")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=500, help="How many findings.")] = 50,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List a site's findings, newest first."""

    async def work(session: AsyncSession) -> list[Finding]:
        script_id = (await versions.find_script(session, site, locator)).id if locator else None
        return await findings.list_findings(
            session,
            site,
            status=status,
            min_severity=min_severity,
            script_id=script_id,
            limit=limit,
        )

    rows = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_finding_json(f) for f in rows], indent=2))
        return
    if not rows:
        typer.echo(f"no findings for {site}")
        return
    for finding in rows:
        typer.echo(
            f"{finding.created_at:%Y-%m-%d %H:%M:%S}Z  {finding.status.value:<12} {finding.id}"
        )
        _finding_line(finding)


@findings_app.command("show")
def findings_show(
    finding_id: Annotated[str, typer.Argument(metavar="FINDING_ID")],
    max_hunks: Annotated[int, typer.Option(min=1, help="Hunks to print.")] = 20,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show a finding with its evidence: for a change, the diff and what it references."""
    parsed = _finding_id(finding_id)

    async def work(session: AsyncSession) -> tuple[Finding, str, list[explain.Explanation]]:
        finding, site = await findings.get_finding(session, parsed)
        stored = await explain.stored_explanations(session, [finding.id])
        return finding, site, stored.get(finding.id, [])

    finding, site, explanations = _run(url, work)
    if as_json:
        out = {
            **_finding_json(finding, detail=True),
            "site": site,
            "explanations": [e.to_dict() for e in explanations],
        }
        typer.echo(json.dumps(out, indent=2))
        return
    detail = finding.detail
    typer.echo(f"finding {finding.id} ({site}): {finding.kind}, {finding.status.value}")
    _finding_line(finding)
    flag = " [payment]" if detail.get("payment_page") else ""
    typer.echo(f"  pages{flag}: {', '.join(detail.get('pages', []))}")
    if detail.get("rendered_pages"):
        loaded_by = ", ".join(detail.get("loaded_by") or []) or "unknown"
        typer.echo(
            f"  found by rendering the page; loaded by: {loaded_by}"
            + ("; it removed its own element" if detail.get("detached") else "")
        )
    if finding.kind == FindingKind.SCRIPT_CLOAKED:
        typer.echo(
            f"  {detail.get('url')}: a direct download got sha384 "
            f"{_short(str(detail.get('from_sha384')), 16)} twice; the browser got "
            f"{_short(str(detail.get('to_sha384')), 16)} (the diff below goes from one to "
            "the other)"
        )
    if finding.status_changed_by:
        typer.echo(
            f"  {finding.status.value} by {finding.status_changed_by}"
            + (f": {finding.status_note}" if finding.status_note else "")
        )
    for e in explanations:
        typer.echo(f"  explained by {e.explainer} (advisory): {e.summary}")
    if "tokens" in detail:
        hunks = [Hunk.from_dict(h) for h in detail.get("hunks") or []]
        text = render_hunks(hunks, max_hunks=max_hunks, total=detail.get("hunk_count"))
        _print_analysis(detail, text)
        if detail.get("verdicts") or detail.get("signals_added"):
            _print_verdicts(detail.get("verdicts", []))
            _print_signals(detail.get("signals_added", []), "new signals")
    else:
        if detail.get("hosts_referenced"):
            typer.echo(f"  hosts referenced: {', '.join(detail['hosts_referenced'][:10])}")
        if "verdicts" in detail:  # findings raised before the heuristics existed have none
            _print_verdicts(detail["verdicts"])
            _print_signals(detail.get("signals", []))


def _set_finding(
    finding_id: str, status: FindingStatus, note: str | None, actor: str | None, url: str | None
) -> None:
    parsed = _finding_id(finding_id)

    async def work(session: AsyncSession) -> Finding:
        finding, _ = await findings.set_status(
            session, parsed, status, actor=_actor(actor), note=note
        )
        return finding

    finding = _run(url, work)
    typer.echo(f"finding {finding.id} is now {finding.status.value}")


Note = Annotated[str | None, typer.Option("--note", "-n", help="What was done or decided.")]


@findings_app.command("ack")
def findings_ack(
    finding_id: Annotated[str, typer.Argument(metavar="FINDING_ID")],
    note: Note = None,
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Acknowledge a finding (someone is on it). Recorded in the audit trail."""
    _set_finding(finding_id, FindingStatus.ACKNOWLEDGED, note, actor, url)


@findings_app.command("resolve")
def findings_resolve(
    finding_id: Annotated[str, typer.Argument(metavar="FINDING_ID")],
    note: Note = None,
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Resolve a finding; --note saying what was done is required. Audited."""
    _set_finding(finding_id, FindingStatus.RESOLVED, note, actor, url)


@findings_app.command("reopen")
def findings_reopen(
    finding_id: Annotated[str, typer.Argument(metavar="FINDING_ID")],
    note: Note = None,
    actor: Actor = None,
    url: DatabaseURL = None,
) -> None:
    """Reopen an acknowledged or resolved finding. Audited."""
    _set_finding(finding_id, FindingStatus.OPEN, note, actor, url)


@findings_app.command("explain")
def findings_explain(
    finding_id: Annotated[str, typer.Argument(metavar="FINDING_ID")],
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Ask the explainer again instead of reusing.")
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Explain a finding in plain language (SENTINEL_EXPLAINER: builtin or llm). Stored.

    Advisory: the severity and verdicts come from the rules and are never changed by it.
    """
    parsed = _finding_id(finding_id)
    explainer = Settings().make_explainer()

    async def work(session: AsyncSession) -> explain.Result:
        try:
            return await explain.explain_finding(session, parsed, explainer, refresh=refresh)
        finally:
            await explainer.aclose()

    result = _run(url, work)
    e = result.explanation
    if as_json:
        out = {
            "finding_id": str(result.finding.id),
            "site": result.site_name,
            "cached": result.cached,
            **e.to_dict(),
        }
        typer.echo(json.dumps(out, indent=2))
        return
    if e.fallback:
        typer.secho(
            f"note: {explainer.name} failed ({e.fallback}); this is the built-in explanation",
            fg=typer.colors.YELLOW,
            err=True,
        )
    finding = result.finding
    typer.echo(f"finding {finding.id} ({result.site_name}): {finding.kind}, {finding.status.value}")
    _finding_line(finding)
    stored = (
        f"stored {e.created_at:%Y-%m-%d %H:%M:%S}Z" + (", reused" if result.cached else "")
        if e.created_at
        else "not stored"
    )
    typer.echo(f"  explained by {e.explainer} ({stored}); advisory, the severity is the rules'")
    typer.echo("")
    for line in explain.lines(e):
        typer.echo(f"  {line}")


_CONTENT_TYPES = {
    "auto": "application/json",
    "csp-report": "application/csp-report",
    "reporting-api": "application/reports+json",
}


@csp_app.command("ingest")
def csp_ingest(
    site: str,
    path: Annotated[
        str, typer.Argument(metavar="FILE", help="A saved report payload, or - for stdin.")
    ],
    report_format: Annotated[
        str,
        typer.Option(
            "--format",
            help="auto (by shape), csp-report (report-uri) or reporting-api (report-to).",
        ),
    ] = "auto",
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Load a saved CSP report payload, exactly as the collector would.

    The same validation, normalization and dedupe apply; the rate limit doesn't.
    """
    content_type = _CONTENT_TYPES.get(report_format)
    if content_type is None:
        typer.secho(
            f"error: --format is one of {', '.join(_CONTENT_TYPES)}", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=2)
    settings = Settings()
    try:
        body = typer.get_binary_stream("stdin").read() if path == "-" else Path(path).read_bytes()
    except OSError as exc:
        typer.secho(f"error: cannot read {path}: {exc.strerror}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    if len(body) > settings.csp_max_body_bytes:
        typer.secho(
            f"error: {path} is larger than SENTINEL_CSP_MAX_BODY_BYTES "
            f"({settings.csp_max_body_bytes} bytes)",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    async def work(session: AsyncSession) -> violations.IngestResult:
        return await violations.ingest_payload(
            session, site, body, content_type, limits=settings.ingest_limits()
        )

    try:
        result = _run(url, work)
    except (PayloadError, UnsupportedContentTypeError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    if as_json:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return
    typer.echo(
        f"{result.format.value}: {result.received} received, {result.accepted} accepted "
        f"({result.groups_new} new groups, {result.groups_updated} updated)"
    )
    if result.dropped:
        reasons = ", ".join(f"{reason} {count}" for reason, count in result.dropped.items())
        typer.echo(f"  dropped: {reasons}")


def _violation_json(group: CspViolation, *, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": str(group.id),
        "fingerprint": group.fingerprint,
        "document_url": group.document_url,
        "effective_directive": group.effective_directive,
        "blocked": group.blocked,
        "blocked_kind": group.blocked_kind.value,
        "blocked_host": group.blocked_host,
        "disposition": group.disposition.value,
        "source_file": group.source_file,
        "line": group.line,
        "column": group.column,
        "status_code": group.status_code,
        "sample": group.sample,
        "policy_sha256": group.policy_sha256,
        "report_format": group.report_format.value,
        "count": group.count,
        "first_seen_at": group.first_seen_at.isoformat(),
        "last_seen_at": group.last_seen_at.isoformat(),
    }
    if detail:
        data["original_policy"] = group.original_policy
    return data


def _location(group: CspViolation) -> str:
    if group.source_file is None:
        return f"line {group.line}" if group.line is not None else ""
    return group.source_file + (f":{group.line}" if group.line is not None else "")


@csp_app.command("violations")
def csp_violations(
    site: str,
    directive: Annotated[
        str | None, typer.Option(help="Only this directive, e.g. script-src-elem.")
    ] = None,
    disposition: Annotated[
        CspDisposition | None,
        typer.Option(
            help="enforce (blocked), report (report-only) or unknown.", case_sensitive=False
        ),
    ] = None,
    host: Annotated[str | None, typer.Option("--host", help="Only this blocked host.")] = None,
    order: Annotated[
        violations.ViolationOrder,
        typer.Option("--order", help="last_seen or count.", case_sensitive=False),
    ] = violations.ViolationOrder.LAST_SEEN,
    limit: Annotated[int, typer.Option(min=1, max=500, help="How many groups.")] = 50,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List a site's CSP violation groups, most recently seen first."""

    async def work(session: AsyncSession) -> violations.ViolationPage:
        return await violations.list_violations(
            session,
            site,
            directive=directive,
            disposition=disposition,
            blocked_host=host,
            order=order,
            limit=limit,
        )

    page = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "site": site,
                    "total_groups": page.total_groups,
                    "total_reports": page.total_reports,
                    "violations": [_violation_json(g) for g in page.groups],
                },
                indent=2,
            )
        )
        return
    if not page.groups:
        typer.echo(f"no CSP violations recorded for {site}")
        return
    typer.echo(
        f"{page.total_groups} groups, {page.total_reports} reports"
        + (f" (showing {len(page.groups)})" if len(page.groups) < page.total_groups else "")
    )
    for g in page.groups:
        typer.echo(
            f"{g.count:>6}x  {g.disposition.value:<8} {g.effective_directive:<16} {g.blocked}"
        )
        where = _location(g)
        typer.echo(
            f"         on {g.document_url}"
            + (f" from {where}" if where else "")
            + f"  (last {g.last_seen_at:%Y-%m-%d %H:%M:%S}Z)"
        )
        if g.sample:
            typer.echo(f"         sample: {g.sample}")


@csp_app.command("show")
def csp_show(
    site: str,
    violation_id: Annotated[str, typer.Argument(metavar="VIOLATION_ID")],
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Show one violation group with the policy that was violated."""
    try:
        parsed = uuid.UUID(violation_id)
    except ValueError:
        typer.secho(f"error: {violation_id!r} is not a violation id", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None

    async def work(session: AsyncSession) -> CspViolation:
        return await violations.get_violation(session, site, parsed)

    group = _run(url, work)
    if as_json:
        typer.echo(json.dumps(_violation_json(group, detail=True), indent=2))
        return
    typer.echo(f"CSP violation {group.id} ({site}): reported {group.count} times")
    typer.echo(f"  directive:   {group.effective_directive} ({group.disposition.value})")
    host = f" (host {group.blocked_host})" if group.blocked_host else ""
    typer.echo(f"  blocked:     {group.blocked} [{group.blocked_kind.value}]{host}")
    typer.echo(f"  page:        {group.document_url}")
    where = _location(group)
    if where:
        typer.echo(f"  source:      {where}" + (f":{group.column}" if group.column else ""))
    if group.sample:
        typer.echo(f"  sample:      {group.sample}")
    typer.echo(
        f"  seen:        {group.first_seen_at:%Y-%m-%d %H:%M:%S}Z to "
        f"{group.last_seen_at:%Y-%m-%d %H:%M:%S}Z (last via {group.report_format.value})"
    )
    if group.original_policy:
        typer.echo(f"  policy:      {group.original_policy}")


_SPARKS = "·▁▂▃▄▅▆▇█"


def _sparkline(counts: Sequence[int]) -> str:
    top = max(counts, default=0)
    if top == 0:
        return _SPARKS[0] * len(counts)
    return "".join(_SPARKS[0 if c == 0 else max(1, round(c / top * 8))] for c in counts)


@csp_app.command("rollups")
def csp_rollups(
    site: str,
    by: Annotated[
        violations.RollupDimension,
        typer.Option(help="directive, blocked or both.", case_sensitive=False),
    ] = violations.RollupDimension.BOTH,
    hours: Annotated[
        int,
        typer.Option(
            min=1, max=violations.MAX_WINDOW_HOURS, help="Window in UTC hours (incl. this one)."
        ),
    ] = 24,
    directive: Annotated[str | None, typer.Option(help="Only this directive.")] = None,
    disposition: Annotated[
        CspDisposition | None,
        typer.Option(help="enforce, report or unknown.", case_sensitive=False),
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=500, help="How many rows.")] = 20,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """What is being blocked over a rolling window, compared with the window before."""

    async def work(session: AsyncSession) -> violations.RollupReport:
        return await violations.rollup(
            session,
            site,
            by=by,
            hours=hours,
            directive=directive,
            disposition=disposition,
            limit=limit,
        )

    report = _run(url, work)
    if as_json:
        typer.echo(json.dumps(report.to_dict(), indent=2))
        return
    typer.echo(
        f"{site}: {report.total} reports in the last {hours}h "
        f"(the {hours}h before: {report.previous_total})"
    )
    typer.echo(
        f"  {_sparkline([c for _, c in report.buckets])}  "
        f"{report.window_start:%Y-%m-%d %H:00}Z to {report.window_end:%Y-%m-%d %H:00}Z"
    )
    if not report.rows:
        return
    labels = {
        violations.RollupDimension.DIRECTIVE: "directive",
        violations.RollupDimension.BLOCKED: "blocked",
        violations.RollupDimension.BOTH: f"{'directive':<16}  blocked",
    }
    typer.echo(f"  {'count':>7} {'before':>7}  {labels[by]}")
    for row in report.rows:
        key = "  ".join(
            part
            for part in (
                f"{row.directive:<16}" if row.directive is not None else None,
                row.blocked,
            )
            if part is not None
        ).rstrip()
        typer.echo(f"  {row.count:>7} {row.previous:>7}  {key}" + ("  NEW" if row.new else ""))


@csp_app.command("prune")
def csp_prune(
    days: Annotated[
        int | None,
        typer.Option(
            min=1,
            help="Keep this many days of rollups. Defaults to SENTINEL_CSP_ROLLUP_RETENTION_DAYS.",
        ),
    ] = None,
    url: DatabaseURL = None,
) -> None:
    """Delete hourly rollups older than the retention period."""
    keep = days or Settings().csp_rollup_retention_days

    async def work(session: AsyncSession) -> int:
        return await violations.prune_rollups(
            session, before=violations.hour_bucket(utcnow()) - timedelta(days=keep)
        )

    deleted = _run(url, work)
    typer.echo(f"deleted {deleted} rollup buckets older than {keep} days")


def _subscriber(settings: Settings) -> Subscriber:  # pragma: no cover - needs a broker
    from script_sentinel.kafka import AioKafkaSubscriber

    assert settings.kafka_bootstrap_servers is not None
    return AioKafkaSubscriber(
        settings.kafka_bootstrap_servers,
        settings.kafka_topic,
        group_id=settings.kafka_consumer_group,
    )


@csp_app.command("consume")
def csp_consume(
    idle_exit: Annotated[
        float | None,
        typer.Option(
            "--idle-exit",
            min=0,
            help="Stop once nothing has arrived for this many seconds (batch jobs, tests). "
            "Without it, runs until interrupted.",
        ),
    ] = None,
    batch: Annotated[int, typer.Option(min=1, max=100_000, help="Records per batch.")] = 1000,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Apply CSP reports from Kafka to the database (SENTINEL_CSP_INGEST_MODE=kafka).

    Each batch and the offsets it reaches are written in one transaction, so restarting or
    a redelivered message never counts a report twice.
    """
    settings = Settings()
    if not settings.kafka_bootstrap_servers:
        typer.secho("error: set SENTINEL_KAFKA_BOOTSTRAP_SERVERS", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    subscriber = _subscriber(settings)

    async def main() -> ConsumeStats:
        engine = make_engine(_url(url), pool_pre_ping=True)
        consumer = ReportConsumer(
            subscriber,
            make_sessionmaker(engine),
            group=settings.kafka_consumer_group,
            max_groups=settings.csp_max_groups_per_site,
            batch_size=batch,
        )
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (os_signal.SIGINT, os_signal.SIGTERM):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, stop.set)
        try:
            await consumer.start()
            return await consumer.run(idle_exit=idle_exit, stop=stop)
        finally:
            for sig in (os_signal.SIGINT, os_signal.SIGTERM):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.remove_signal_handler(sig)
            await consumer.close()
            await engine.dispose()

    stats = asyncio.run(main())
    if as_json:
        typer.echo(json.dumps(stats.to_dict(), indent=2))
        return
    dropped = ", ".join(f"{k} {v}" for k, v in stats.dropped.items())
    typer.echo(
        f"{stats.messages} messages in {stats.batches} batches: {stats.written} reports "
        f"written, {stats.duplicates} duplicates skipped, {stats.poison} unreadable"
        + (f", dropped: {dropped}" if dropped else "")
    )


# --- The CSP builder --------------------------------------------------------------------------

PageOption = Annotated[
    str | None, typer.Option("--page", help="Only this page's scripts (e.g. the checkout).")
]
GranularityOption = Annotated[
    csp_builder.Granularity,
    typer.Option(
        help="How third-party scripts are named: origin, directory or url.", case_sensitive=False
    ),
]
NonceOption = Annotated[
    bool,
    typer.Option(
        "--nonce", help="Cover scripts that carry a nonce with a per-response 'nonce-{nonce}'."
    ),
]
FromReportsOption = Annotated[
    csp_builder.FromReports,
    typer.Option(
        "--from-reports",
        help="Take non-script sources from reports: none, passive (images, styles, fonts, "
        "media, frames) or all (adds connect-src, form-action, worker-src).",
        case_sensitive=False,
    ),
]
MinReportsOption = Annotated[
    int, typer.Option(min=1, help="Reports a source needs in the window to be added.")
]
HoursOption = Annotated[
    int,
    typer.Option(min=1, max=csp_builder.MAX_WINDOW_HOURS, help="Report window in hours."),
]
ReportUriOption = Annotated[
    str | None,
    typer.Option(
        "--report-uri",
        help="Where browsers should send reports. Defaults to this collector under "
        "SENTINEL_PUBLIC_URL.",
    ),
]

# `sentinel csp checklist --fail-if-not-ready` exits with this when a step fails.
EXIT_NOT_READY = 6


def _builder_run[T](
    url: str | None,
    site: str,
    options: csp_builder.Options,
    then: Callable[[csp_builder.Context, csp_builder.Suggestion], T],
) -> T:
    public_url = Settings().public_url

    async def work(session: AsyncSession) -> T:
        checked = options.validate()
        ctx = await csp_builder.load(session, site, hours=checked.hours)
        return then(ctx, csp_builder.suggest(ctx, checked, public_url=public_url))

    return _run(url, work)


def _shorten(text: str, width: int = 60) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


@csp_app.command("suggest")
def csp_suggest(
    site: str,
    page: PageOption = None,
    granularity: GranularityOption = csp_builder.Granularity.ORIGIN,
    nonce: NonceOption = False,
    from_reports: FromReportsOption = csp_builder.FromReports.PASSIVE,
    min_reports: MinReportsOption = csp_builder.DEFAULT_MIN_REPORTS,
    hours: HoursOption = csp_builder.DEFAULT_WINDOW_HOURS,
    report_uri: ReportUriOption = None,
    header_only: Annotated[
        bool, typer.Option("--header", help="Print only the policy, for scripts.")
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Suggest a policy from the approved inventory and recent CSP reports.

    Script sources come only from approved scripts in each page's latest scan; reports add
    sources for the other directives. Everything left out is listed with the reason.
    """
    options = csp_builder.Options(
        page=page,
        granularity=granularity,
        nonce=nonce,
        from_reports=from_reports,
        min_reports=min_reports,
        hours=hours,
        report_uri=report_uri,
    )
    suggestion = _builder_run(url, site, options, lambda _ctx, s: s)
    if as_json:
        typer.echo(json.dumps(suggestion.to_dict(), indent=2))
        return
    if header_only:
        typer.echo(suggestion.policy_text())
        return
    scope = f"page {page}" if page else f"site {site}"
    typer.echo(f"Suggested policy for {scope} (reports from the last {hours}h)")
    typer.echo("")
    for name, value in suggestion.headers().items():
        typer.echo(f"  {name}: {value}")
    typer.echo("")
    for item in suggestion.to_dict()["directives"]:
        typer.echo(f"  {item['name']}")
        for source in item["sources"]:
            detail = source["detail"]
            more = f" (+{len(detail) - 1} more)" if len(detail) > 1 else ""
            why = _shorten(detail[0], 70) + more if detail else ""
            typer.echo(f"    {_shorten(source['source'], 58):<58}  {source['origin']:<9}  {why}")
    if suggestion.excluded:
        typer.echo("\nLeft out (blocked once enforced):")
        for excluded in suggestion.excluded:
            where = " (payment page)" if excluded.payment_page else ""
            typer.echo(f"  {excluded.status.value:<8}  {excluded.locator}{where}")
    if suggestion.candidates:
        typer.echo("\nAsked for by reports, not included:")
        for cand in suggestion.candidates:
            typer.echo(
                f"  {cand.directive:<12} {_shorten(cand.source, 40):<40} "
                f"{cand.reports:>6} reports  {cand.reason}"
            )
    if suggestion.sri:
        typer.echo("\nPinned but not integrity-checked by the browser; add:")
        for advice in suggestion.sri:
            typer.echo(f'  {advice.locator}\n    integrity="{advice.integrity}" crossorigin')
    for warning in suggestion.warnings:
        typer.secho(f"warning: {warning}", fg=typer.colors.YELLOW, err=True)


_CHECK_LABEL = {
    csp_policy.Outcome.ALLOWED: "allowed",
    csp_policy.Outcome.BLOCKED: "BLOCKED",
    csp_policy.Outcome.UNKNOWN: "unknown",
}


@csp_app.command("compare")
def csp_compare(
    site: str,
    candidate: Annotated[
        str | None,
        typer.Option("--candidate", help="A policy to try against the inventory and the reports."),
    ] = None,
    page: PageOption = None,
    granularity: GranularityOption = csp_builder.Granularity.ORIGIN,
    nonce: NonceOption = False,
    from_reports: FromReportsOption = csp_builder.FromReports.PASSIVE,
    min_reports: MinReportsOption = csp_builder.DEFAULT_MIN_REPORTS,
    hours: HoursOption = csp_builder.DEFAULT_WINDOW_HOURS,
    report_uri: ReportUriOption = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Decide every script on every page against the deployed policies (enforced and
    report-only, from the latest scan), the suggestion and an optional candidate."""
    options = csp_builder.Options(
        page=page,
        granularity=granularity,
        nonce=nonce,
        from_reports=from_reports,
        min_reports=min_reports,
        hours=hours,
        report_uri=report_uri,
    )
    comparison = _builder_run(
        url, site, options, lambda ctx, s: csp_builder.compare(ctx, s, candidate)
    )
    if as_json:
        typer.echo(json.dumps(comparison.to_dict(), indent=2))
        return
    sets = list(comparison.summary)
    set_labels: dict[str, str] = {
        "enforced": "enforced",
        "report_only": "report-only",
        "suggested": "suggested",
        "candidate": "candidate",
    }
    for warning in comparison.candidate_warnings:
        typer.secho(f"warning: candidate: {warning}", fg=typer.colors.YELLOW, err=True)
    for pc in comparison.pages:
        where = ", payment page" if pc.payment_page else ""
        scanned = f"scanned {pc.scanned_at:%Y-%m-%d %H:%M}Z" if pc.scanned_at else "never scanned"
        typer.echo(f"{pc.url} ({scanned}{where})")
        typer.echo(f"  enforced:    {'; '.join(pc.enforced) or '(none)'}")
        typer.echo(f"  report-only: {'; '.join(pc.report_only) or '(none)'}")
        for name in ("enforced", "report_only"):
            for weakness in pc.weaknesses[name]:
                typer.echo(f"  ! {set_labels[name]}: {weakness}")
        if pc.scripts:
            header = "".join(f"{set_labels[n]:>13}" for n in sets)
            typer.echo(f"  {'status':<9}{'script':<52}{header}")
            for sv in pc.scripts:
                cells = "".join(
                    f"{_CHECK_LABEL[sv.outcomes[n].outcome] if n in sv.outcomes else '-':>13}"
                    for n in sets
                )
                typer.echo(f"  {sv.status.value:<9}{_shorten(sv.locator, 50):<52}{cells}")
        typer.echo("")
    typer.echo("Summary:")
    for name, tally in comparison.summary.items():
        typer.echo(
            f"  {set_labels[name]:<12} {len(tally.approved_blocked)} approved blocked, "
            f"{len(tally.unapproved_allowed)} unapproved allowed, {len(tally.unknown)} unknown"
        )
    for name, impact in comparison.reports.items():
        typer.echo(
            f"Reports in the last {hours}h against the {set_labels[name]} policy: "
            f"{impact.allowed} allowed, {impact.blocked} blocked, {impact.unknown} unknown"
        )
        for row in impact.top_blocked[:5]:
            typer.echo(f"  {row['reports']:>7}  {row['directive']:<16} {row['blocked']}")


_STEP_COLOURS = {
    csp_builder.Status.PASS: typer.colors.GREEN,
    csp_builder.Status.WARN: typer.colors.YELLOW,
    csp_builder.Status.FAIL: typer.colors.RED,
    csp_builder.Status.TODO: typer.colors.BLUE,
}


@csp_app.command("checklist")
def csp_checklist(
    site: str,
    page: PageOption = None,
    granularity: GranularityOption = csp_builder.Granularity.ORIGIN,
    nonce: NonceOption = False,
    from_reports: FromReportsOption = csp_builder.FromReports.PASSIVE,
    min_reports: MinReportsOption = csp_builder.DEFAULT_MIN_REPORTS,
    hours: HoursOption = csp_builder.DEFAULT_WINDOW_HOURS,
    report_uri: ReportUriOption = None,
    fail_if_not_ready: Annotated[
        bool,
        typer.Option(
            "--fail-if-not-ready", help=f"Exit {EXIT_NOT_READY} when any step fails (CI gates)."
        ),
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """The rollout checklist: what has to be true before enforcing the policy."""
    options = csp_builder.Options(
        page=page,
        granularity=granularity,
        nonce=nonce,
        from_reports=from_reports,
        min_reports=min_reports,
        hours=hours,
        report_uri=report_uri,
    )
    result = _builder_run(
        url,
        site,
        options,
        lambda ctx, s: csp_builder.checklist(ctx, s, csp_builder.compare(ctx, s)),
    )
    if as_json:
        typer.echo(json.dumps(result.to_dict(), indent=2))
    else:
        counts = result.to_dict()["counts"]
        verdict = "ready to enforce" if result.ready_to_enforce else "not ready to enforce"
        typer.echo(
            f"{site}: {verdict} ("
            + ", ".join(f"{counts[s.value]} {s.value}" for s in csp_builder.Status)
            + ")"
        )
        for step in result.steps:
            mark = typer.style(f"[{step.status.value.upper():>4}]", fg=_STEP_COLOURS[step.status])
            typer.echo(f"  {mark} {step.title}  ({step.id})")
            typer.echo(f"         {step.detail}")
            for item in step.items:
                typer.echo(f"         - {item}")
    if fail_if_not_ready and not result.ready_to_enforce:
        raise typer.Exit(code=EXIT_NOT_READY)


# --- The worker, schedules and alerts --------------------------------------------------------

schedule_app = typer.Typer(
    help="See when each site is scanned next, and pause, resume or hurry its schedule.",
    no_args_is_help=True,
)
app.add_typer(schedule_app, name="schedule")
webhooks_app = typer.Typer(
    help="Register HMAC-signed webhooks (JSON or Slack-compatible), follow their deliveries, "
    "and encrypt their URLs and secrets at rest.",
    no_args_is_help=True,
)
app.add_typer(webhooks_app, name="webhooks")

# `sentinel webhooks reseal --check` exits with this when a URL or secret isn't stored the
# way the keyring says it should be.
EXIT_NOT_SEALED = 8


def _webhook_keyring(settings: Settings | None = None) -> Keyring | None:
    """The configured keyring; a configuration error exits 2 with the reason."""
    try:
        return (settings or Settings()).webhook_keyring()
    except KeyringError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None


alerts_app = typer.Typer(help="List the alerts the outbox raised.", no_args_is_help=True)
app.add_typer(alerts_app, name="alerts")


def _ts(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _schedule_json(view: schedule.ScheduleView) -> dict[str, Any]:
    return {
        "site": view.site,
        "interval_hours": view.interval_hours,
        "next_run_at": _ts(view.next_run_at),
        "paused": view.paused,
        "last_attempt_at": _ts(view.last_attempt_at),
        "last_success_at": _ts(view.last_success_at),
        "last_scan_id": str(view.last_scan_id) if view.last_scan_id else None,
        "consecutive_failures": view.consecutive_failures,
        "last_error": view.last_error,
        "has_pages": view.has_pages,
        "overdue": view.overdue,
    }


def _schedule_line(view: schedule.ScheduleView) -> None:
    if not view.has_pages:
        when = "no pages"
    elif view.paused:
        when = "paused"
    elif view.next_run_at is None:
        when = "due now (never scanned)"
    else:
        when = f"next {view.next_run_at:%Y-%m-%d %H:%M}Z"
    last = f"{view.last_success_at:%Y-%m-%d %H:%M}Z" if view.last_success_at else "never"
    flags = []
    if view.consecutive_failures:
        flags.append(f"{view.consecutive_failures} failed in a row")
    if view.overdue:
        flags.append("OVERDUE: no successful scan in 7 days")
    typer.echo(
        f"{view.site:<24} every {view.interval_hours:>3}h  {when:<26} last ok {last}"
        + (f"  [{'; '.join(flags)}]" if flags else "")
    )
    if view.last_error:
        typer.echo(f"    last error: {_shorten(view.last_error, 100)}")


@schedule_app.command("list")
def schedule_list(as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Every site's schedule: next run, last successful scan, failures, 7-day compliance."""

    async def work(session: AsyncSession) -> list[schedule.ScheduleView]:
        return await schedule.list_schedules(session)

    views = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_schedule_json(v) for v in views], indent=2))
        return
    if not views:
        typer.echo("no sites; add one with: sentinel sites add --help")
    for view in views:
        _schedule_line(view)


def _schedule_change(
    url: str | None,
    as_json: bool,
    change: Callable[[AsyncSession], Awaitable[schedule.ScheduleView]],
) -> None:
    view = _run(url, change)
    if as_json:
        typer.echo(json.dumps(_schedule_json(view), indent=2))
    else:
        _schedule_line(view)


@schedule_app.command("pause")
def schedule_pause(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Stop scheduled scans of SITE (manual scans still run)."""
    _schedule_change(url, as_json, lambda s: schedule.set_paused(s, site, True))


@schedule_app.command("resume")
def schedule_resume(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Resume scheduled scans of SITE."""
    _schedule_change(url, as_json, lambda s: schedule.set_paused(s, site, False))


@schedule_app.command("run-now")
def schedule_run_now(site: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Make SITE due on the worker's next poll (and resume it if paused)."""
    _schedule_change(url, as_json, lambda s: schedule.run_now(s, site))


def _webhook_json(
    hook: Webhook, site_name: str | None, keyring: Keyring | None, *, secret: bool = False
) -> dict[str, Any]:
    stored = webhooks.StoredCredentials.of(hook, keyring)
    out: dict[str, Any] = {
        "id": str(hook.id),
        "name": hook.name,
        "site": site_name,
        "url": stored.url,
        "events": list(hook.events),
        "min_severity": hook.min_severity.value,
        "format": hook.format.value,
        "enabled": hook.enabled,
        "secret_hint": stored.secret_hint,
        "encrypted": stored.encrypted,
        "key_ids": stored.key_ids,
        "credentials_error": stored.error,
        "created_at": hook.created_at.isoformat(),
    }
    if secret:
        out["secret"] = webhooks.credentials(hook, keyring).secret
    return out


def _webhook_line(hook: Webhook, site_name: str | None, keyring: Keyring | None) -> None:
    stored = webhooks.StoredCredentials.of(hook, keyring)
    state = "enabled" if hook.enabled else "disabled"
    typer.echo(
        f"{hook.name:<20} {state:<8} {hook.format.value:<5} >= {hook.min_severity.value:<8} "
        f"{site_name or '(all sites)'}  {stored.url or '(URL unreadable)'}"
    )
    typer.echo(
        f"    events: {', '.join(hook.events)}  secret: {stored.secret_hint or '(unreadable)'}"
        f"  stored: {stored.describe()}"
    )
    if stored.error:
        typer.secho(f"    cannot open: {stored.error}", fg=typer.colors.RED)


EventsOption = Annotated[
    list[str] | None,
    typer.Option(
        "--event",
        help="Event to send (repeatable): findings.raised, scan.failed, scan.recovered. "
        "Defaults to all of them.",
    ),
]
MinSeverityOption = Annotated[
    Severity | None,
    typer.Option(
        "--min-severity",
        help="Only events at least this severe (default medium).",
        case_sensitive=False,
    ),
]
FormatOption = Annotated[
    WebhookFormat | None,
    typer.Option(
        "--format", help="json, or slack for a Slack incoming webhook.", case_sensitive=False
    ),
]


@webhooks_app.command("add")
def webhooks_add(
    name: str,
    target: Annotated[str, typer.Argument(metavar="URL", help="Where alerts are posted.")],
    site: Annotated[
        str | None, typer.Option("--site", help="Only this site's alerts (default: all).")
    ] = None,
    events: EventsOption = None,
    min_severity: MinSeverityOption = None,
    fmt: FormatOption = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Register a webhook and print its signing secret (shown only this once).

    With SENTINEL_WEBHOOK_KEYS set, the URL and secret are stored encrypted."""
    keyring = _webhook_keyring()

    async def work(session: AsyncSession) -> Webhook:
        return await webhooks.create_webhook(
            session,
            name=name,
            url=target,
            site_name=site,
            events=events or webhooks.DEFAULT_EVENTS,
            min_severity=min_severity or Severity.MEDIUM,
            fmt=fmt or WebhookFormat.JSON,
            address_guard=Settings().address_guard(),
            keyring=keyring,
        )

    hook = _run(url, work)
    if as_json:
        typer.echo(json.dumps(_webhook_json(hook, site, keyring, secret=True), indent=2))
        return
    _webhook_line(hook, site, keyring)
    secret = webhooks.credentials(hook, keyring).secret
    typer.echo(f"secret (store it now; it is not shown again): {secret}")


@webhooks_app.command("list")
def webhooks_list(as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List webhooks (secrets are shown as a prefix only) and how they are stored."""
    keyring = _webhook_keyring()

    async def work(session: AsyncSession) -> tuple[list[Webhook], dict[uuid.UUID, str]]:
        hooks = await webhooks.list_webhooks(session)
        return hooks, await webhooks.site_names(session, hooks)

    hooks, names = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                [
                    _webhook_json(h, names.get(h.site_id) if h.site_id else None, keyring)
                    for h in hooks
                ],
                indent=2,
            )
        )
        return
    if not hooks:
        typer.echo("no webhooks; add one with: sentinel webhooks add NAME URL")
    for hook in hooks:
        _webhook_line(hook, names.get(hook.site_id) if hook.site_id else None, keyring)


@webhooks_app.command("update")
def webhooks_update(
    name: str,
    target: Annotated[str | None, typer.Option("--endpoint", help="A new endpoint URL.")] = None,
    events: EventsOption = None,
    min_severity: MinSeverityOption = None,
    fmt: FormatOption = None,
    enabled: Annotated[
        bool | None, typer.Option("--enable/--disable", help="Turn deliveries on or off.")
    ] = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Change a webhook. A disabled webhook keeps its pending deliveries for later."""
    keyring = _webhook_keyring()

    async def work(session: AsyncSession) -> tuple[Webhook, str | None]:
        hook = await webhooks.update_webhook(
            session,
            name,
            url=target,
            events=events,
            min_severity=min_severity,
            fmt=fmt,
            enabled=enabled,
            address_guard=Settings().address_guard() if target is not None else None,
            keyring=keyring,
        )
        names = await webhooks.site_names(session, [hook])
        return hook, names.get(hook.site_id) if hook.site_id else None

    hook, site_name = _run(url, work)
    if as_json:
        typer.echo(json.dumps(_webhook_json(hook, site_name, keyring), indent=2))
    else:
        _webhook_line(hook, site_name, keyring)


@webhooks_app.command("rotate-secret")
def webhooks_rotate_secret(name: str, url: DatabaseURL = None) -> None:
    """Replace a webhook's secret and print the new one (shown only this once)."""
    keyring = _webhook_keyring()

    async def work(session: AsyncSession) -> Webhook:
        return await webhooks.rotate_secret(session, name, keyring=keyring)

    hook = _run(url, work)
    secret = webhooks.credentials(hook, keyring).secret
    typer.echo(f"new secret for {hook.name} (store it now; it is not shown again): {secret}")


@webhooks_app.command("remove")
def webhooks_remove(name: str, url: DatabaseURL = None) -> None:
    """Remove a webhook and its deliveries (the alerts stay)."""

    async def work(session: AsyncSession) -> None:
        await webhooks.delete_webhook(session, name)

    _run(url, work)
    typer.echo(f"removed webhook {name}")


@webhooks_app.command("keygen")
def webhooks_keygen(
    key_id: Annotated[
        str | None,
        typer.Option("--key-id", help="The new key's id (default: k + today's date)."),
    ] = None,
    wrap: Annotated[
        bool,
        typer.Option(
            "--wrap",
            help="Have the key service generate the key and print it wrapped "
            "(ID=vault:v1:… with Vault Transit, ID=aws-kms:… with AWS KMS); the plain key "
            "never reaches this machine. Needs SENTINEL_VAULT_* or SENTINEL_AWS_KMS_KEY_ID.",
        ),
    ] = False,
) -> None:
    """Print a new keyring entry (ID=BASE64) for SENTINEL_WEBHOOK_KEYS.

    Put it first in the keyring to encrypt with it, keep the old keys after it until
    `sentinel webhooks reseal` has moved every webhook over, then remove them.
    """
    from script_sentinel import sealing

    kid = key_id or f"k{datetime.now().astimezone():%Y%m%d}"
    try:
        sealing.validate_key_id(kid)
        if not wrap:
            typer.echo(f"{kid}={sealing.generate_key()}")
            return
        with _require_key_service() as service:
            typer.echo(f"{kid}={service.new_entry(kid)}")
    except KeyringError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None


def _require_key_service(settings: Settings | None = None) -> KeyService:
    """The configured key service; raises KeyringError without one."""
    service = (settings or Settings()).key_service()
    if service is None:
        raise KeyringError(
            "this needs a key service: Vault Transit (SENTINEL_VAULT_ADDR, "
            "SENTINEL_VAULT_TRANSIT_KEY and SENTINEL_VAULT_TOKEN, SENTINEL_VAULT_TOKEN_FILE or "
            "a login with SENTINEL_VAULT_AUTH_METHOD) or AWS KMS (SENTINEL_AWS_KMS_KEY_ID)"
        )
    return service


def _stored_as(value: str | None) -> str:
    from script_sentinel.aws_kms import is_aws_ciphertext
    from script_sentinel.kms import wrapped_version

    if value is None:
        return "plaintext"
    version = wrapped_version(value)
    if version is not None:
        return f"vault v{version}"
    return "aws kms" if is_aws_ciphertext(value) else "wrapped"


@webhooks_app.command("keyring")
def webhooks_keyring(
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help=f"Exit {EXIT_NOT_SEALED} if an entry is stored in plaintext, or wrapped "
            "under an older version of the Transit key (for CI or a compliance check).",
        ),
    ] = False,
    as_json: JsonOutput = False,
) -> None:
    """Show the webhook keyring: each key's id, its role and how it is stored.

    Opens the keyring the way the API and the worker do (unwrapping wrapped entries with
    Vault Transit or AWS KMS), so a key that doesn't unwrap fails here (exit 2). With
    Vault configured, also reads the Transit key's latest version, to spot entries to
    re-wrap with `sentinel webhooks wrap-keys`. Keys are never printed.
    """
    settings = Settings()
    try:
        # One client for both steps, so a login (AppRole, Kubernetes) happens once.
        service = settings.key_service()
        with service if service is not None else contextlib.nullcontext():
            keyring = settings.webhook_keyring(key_service=service)
            if keyring is None:
                raise KeyringError(
                    "no keyring is configured (SENTINEL_WEBHOOK_KEYS or SENTINEL_WEBHOOK_KEYS_FILE)"
                )
            status = service.status() if service is not None else None
    except KeyringError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None
    from script_sentinel.kms import wrapped_version

    rows = []
    for kid in keyring.ids:
        value = keyring.wrapped_value(kid)
        rows.append(
            {
                "id": kid,
                "role": "seals" if kid == keyring.primary else "opens",
                "stored": _stored_as(value),
                "wrapped_version": wrapped_version(value) if value is not None else None,
                "current": value is not None and status is not None and status.current(kid, value),
            }
        )
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "key_service": status.service if status else None,
                    "key": status.key if status else None,
                    "transit_key": status.key
                    if status and status.service == "vault-transit"
                    else None,
                    "latest_version": status.latest_version if status else None,
                    "keys": rows,
                },
                indent=2,
            )
        )
    else:
        if status is not None:
            typer.echo(status.summary)
        for row in rows:
            note = "" if row["current"] else "  (re-wrap: sentinel webhooks wrap-keys)"
            if row["stored"] == "plaintext":
                note = "  (wrap it: sentinel webhooks wrap-keys)" if service else ""
            typer.echo(f"{row['id']:<20} {row['role']:<6} {row['stored']}{note}")
    if check and not all(row["current"] for row in rows):
        raise typer.Exit(code=EXIT_NOT_SEALED)


@webhooks_app.command("wrap-keys")
def webhooks_wrap_keys(
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help=f"Print what would change instead of the keyring, and exit {EXIT_NOT_SEALED} "
            "if anything would.",
        ),
    ] = False,
    from_key: Annotated[
        list[str] | None,
        typer.Option(
            "--from-key",
            help="AWS KMS only: a previous KMS key whose entries may be opened, to "
            "re-encrypt them under SENTINEL_AWS_KMS_KEY_ID (repeatable).",
        ),
    ] = None,
    as_json: JsonOutput = False,
) -> None:
    """Print the keyring with every entry wrapped the way new entries would be.

    Plain entries are encrypted with the key service. With Vault Transit, entries wrapped
    under an older version of the Transit key (after `vault write -f
    transit/keys/<name>/rotate`) are re-wrapped. With AWS KMS, entries under a previous
    key given with --from-key are re-encrypted under SENTINEL_AWS_KMS_KEY_ID (KMS's own
    rotation keeps the key, so it needs nothing). Both do it without returning the key;
    current entries are kept. The keys themselves don't change, so nothing in the database
    needs resealing: put the output in SENTINEL_WEBHOOK_KEYS (or its file), in the same
    order, and restart. What changed goes to stderr.
    """
    from script_sentinel.aws_kms import AwsKms
    from script_sentinel.sealing import parse_entries

    settings = Settings()
    try:
        text = settings.webhook_keys_text()
        if text is None:
            raise KeyringError(
                "no keyring to wrap: set SENTINEL_WEBHOOK_KEYS or SENTINEL_WEBHOOK_KEYS_FILE "
                "(or start one with `sentinel webhooks keygen --wrap`)"
            )
        with _require_key_service(settings) as service:
            if from_key:
                if not isinstance(service, AwsKms):
                    raise KeyringError(
                        f"--from-key is for AWS KMS; {service.name} re-wraps after a rotation "
                        "without it"
                    )
                service.accept_previous(tuple(from_key))
            # Every entry must open first: a wrapped one from another key, or a corrupt
            # one, stops here instead of being passed on.
            keyring = settings.webhook_keyring(key_service=service)
            assert keyring is not None
            status = service.status()
            keys = dict(keyring.keys)
            changes = []
            for kid, value in parse_entries(text):
                before = keyring.wrapped_value(kid)
                if before is None:
                    after, action = service.wrap_entry(kid, keys[kid]), "wrapped"
                elif not status.current(kid, before):
                    after, action = service.rewrap_entry(kid, before), "rewrapped"
                else:
                    after, action = value, "current"
                changes.append((kid, _stored_as(before), _stored_as(after), action, after))
    except KeyringError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None
    new_text = "\n".join(f"{kid}={after}" for kid, *_, after in changes)
    changed = sum(1 for change in changes if change[3] != "current")
    if as_json:
        report: dict[str, object] = {
            "key_service": status.service,
            "key": status.key,
            "transit_key": status.key if status.service == "vault-transit" else None,
            "latest_version": status.latest_version,
            "changed": changed,
            "keys": [
                {"id": kid, "before": before, "after": after_label, "action": action}
                for kid, before, after_label, action, _ in changes
            ],
        }
        if not check:
            report["keyring"] = new_text
        typer.echo(json.dumps(report, indent=2))
    else:
        out = sys.stdout if check else sys.stderr
        for kid, before, after_label, action, _ in changes:
            print(f"{kid:<20} {before:<9} -> {after_label:<9} {action}", file=out)
        where = (
            status.key
            if status.latest_version is None
            else f"{status.key}, v{status.latest_version}"
        )
        print(f"{changed} of {len(changes)} keys changed ({where})", file=out)
        if not check:
            typer.echo(new_text)
    if check and changed:
        raise typer.Exit(code=EXIT_NOT_SEALED)


@webhooks_app.command("reseal")
def webhooks_reseal(
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Report what would change; write nothing.")
    ] = False,
    check: Annotated[
        bool,
        typer.Option(
            "--check",
            help=f"Like --dry-run, but exit {EXIT_NOT_SEALED} if anything would change or "
            "can't be opened (for CI or a compliance check).",
        ),
    ] = False,
    plaintext: Annotated[
        bool,
        typer.Option(
            "--plaintext", help="Decrypt instead: store every URL and secret in the clear."
        ),
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Encrypt every webhook's URL and secret with the keyring's first key.

    Seals rows stored in plaintext (written before a keyring was configured) and re-seals
    rows encrypted with an older key, so that key can then be removed. Rows that can't be
    opened are reported and left alone (exit 1). Needs SENTINEL_WEBHOOK_KEYS (or
    SENTINEL_WEBHOOK_KEYS_FILE).
    """
    keyring = _webhook_keyring()
    if keyring is None:
        typer.secho(
            "error: reseal needs a keyring: set SENTINEL_WEBHOOK_KEYS or "
            "SENTINEL_WEBHOOK_KEYS_FILE (make a key with `sentinel webhooks keygen`)",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    write = not (dry_run or check)

    async def work(session: AsyncSession) -> list[webhooks.ResealOutcome]:
        return await webhooks.reseal(session, keyring, to_plaintext=plaintext, dry_run=not write)

    outcomes = _run(url, work)
    counts = {
        action: sum(1 for o in outcomes if o.action == action)
        for action in ("sealed", "rewrapped", "decrypted", "current", "unreadable")
    }
    if as_json:
        report = {
            "primary": None if plaintext else keyring.primary,
            "written": write,
            "counts": counts,
            "outcomes": [
                {
                    "webhook": o.webhook,
                    "field": o.field,
                    "before": o.before,
                    "after": o.after,
                    "action": o.action,
                    "error": o.error,
                }
                for o in outcomes
            ],
        }
        typer.echo(json.dumps(report, indent=2))
    else:
        for o in outcomes:
            line = (
                f"{o.webhook:<20} {o.field:<6} {o.before or 'plaintext'} -> "
                f"{o.after or 'plaintext'}  {o.action}"
            )
            if o.error:
                line += f": {o.error}"
            typer.echo(line)
        summary = ", ".join(f"{n} {action}" for action, n in counts.items())
        typer.echo(f"{summary}{'' if write else ' (nothing written)'}")
    if check and counts["current"] != len(outcomes):
        raise typer.Exit(code=EXIT_NOT_SEALED)
    if counts["unreadable"]:
        raise typer.Exit(code=1)


@webhooks_app.command("test")
def webhooks_test(name: str, as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Queue a test message for one webhook; the worker sends it on its next poll."""

    async def work(session: AsyncSession) -> OutboxEvent:
        return await webhooks.send_test(session, name)

    event = _run(url, work)
    if as_json:
        typer.echo(json.dumps({"event_id": str(event.id), "webhook": name}, indent=2))
    else:
        typer.echo(f"queued test event {event.id} for {name}")


def _delivery_json(delivery: WebhookDelivery) -> dict[str, Any]:
    return {
        "id": str(delivery.id),
        "webhook": delivery.webhook.name,
        "event_id": str(delivery.event_id),
        "event": delivery.event.kind.value,
        "summary": delivery.event.summary,
        "status": delivery.status.value,
        "attempts": delivery.attempts,
        "next_attempt_at": _ts(delivery.next_attempt_at)
        if delivery.status is DeliveryStatus.PENDING
        else None,
        "last_attempt_at": _ts(delivery.last_attempt_at),
        "last_status_code": delivery.last_status_code,
        "last_error": delivery.last_error,
        "delivered_at": _ts(delivery.delivered_at),
        "created_at": delivery.created_at.isoformat(),
    }


@webhooks_app.command("deliveries")
def webhooks_deliveries(
    name: Annotated[str | None, typer.Argument(help="Only this webhook's deliveries.")] = None,
    status: Annotated[
        DeliveryStatus | None,
        typer.Option(help="pending, delivered or failed.", case_sensitive=False),
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=500, help="How many deliveries.")] = 50,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List webhook deliveries, newest first."""

    async def work(session: AsyncSession) -> list[WebhookDelivery]:
        return await webhooks.list_deliveries(session, name, status=status, limit=limit)

    rows = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_delivery_json(d) for d in rows], indent=2))
        return
    if not rows:
        typer.echo("no deliveries")
    for d in rows:
        code = f" HTTP {d.last_status_code}" if d.last_status_code else ""
        error = f" ({d.last_error})" if d.last_error and not d.last_status_code else ""
        typer.echo(
            f"{d.created_at:%Y-%m-%d %H:%M:%S}Z  {d.status.value:<9} {d.webhook.name:<16} "
            f"{d.event.kind.value:<16} attempts {d.attempts}{code}{error}  {d.id}"
        )


@webhooks_app.command("retry")
def webhooks_retry(
    delivery_id: Annotated[str, typer.Argument(metavar="DELIVERY_ID")],
    url: DatabaseURL = None,
) -> None:
    """Send a failed delivery again on the worker's next poll."""
    try:
        parsed = uuid.UUID(delivery_id)
    except ValueError:
        typer.secho(f"error: {delivery_id!r} is not a delivery id", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None

    async def work(session: AsyncSession) -> WebhookDelivery:
        return await webhooks.retry_delivery(session, parsed)

    _run(url, work)
    typer.echo(f"delivery {parsed} queued again")


def _event_out(event: OutboxEvent, deliveries: int) -> dict[str, Any]:
    return {
        "id": str(event.id),
        "kind": event.kind.value,
        "site": event.data.get("site"),
        "severity": event.severity.value,
        "summary": event.summary,
        "data": event.data,
        "deliveries": deliveries,
        "created_at": event.created_at.isoformat(),
    }


@alerts_app.command("list")
def alerts_list(
    site: Annotated[str | None, typer.Option("--site", help="Only this site's alerts.")] = None,
    kind: Annotated[
        EventKind | None, typer.Option("--kind", help="Only alerts of this kind.")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=500, help="How many alerts.")] = 50,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List alerts, newest first, with how many webhooks each went to."""

    async def work(session: AsyncSession) -> list[tuple[OutboxEvent, int]]:
        site_id = (await sites.get_site(session, site)).id if site else None
        events = await outbox.list_events(session, site_id, kind=kind, limit=limit)
        counts = await outbox.delivery_counts(session, [e.id for e in events])
        return [(e, counts.get(e.id, 0)) for e in events]

    rows = _run(url, work)
    if as_json:
        typer.echo(json.dumps([_event_out(e, n) for e, n in rows], indent=2))
        return
    if not rows:
        typer.echo("no alerts")
    for event, n in rows:
        typer.echo(
            f"{event.created_at:%Y-%m-%d %H:%M:%S}Z  {event.severity.value:<8} "
            f"{event.kind.value:<16} {event.summary}  (to {n} webhook{'s' if n != 1 else ''})"
        )


def _print_tick(stats: TickStats, *, as_json: bool) -> None:
    """One worker tick: a JSON line, or a line per site scanned plus the deliveries."""
    if as_json:
        typer.echo(json.dumps(stats.to_dict()))
        return
    for run in stats.scans:
        if run.outcome in ("skipped", "locked"):
            continue
        detail = (
            f"{run.status.value if run.status else ''} scan {run.scan_id}, "
            f"{run.findings} finding{'s' if run.findings != 1 else ''}"
            if run.scan_id
            else ""
        )
        typer.echo(
            f"{run.site}: {run.outcome}"
            + (f" ({detail})" if detail else "")
            + (f": {_shorten(run.error, 120)}" if run.error else "")
        )
    d = stats.deliveries
    if d.claimed:
        typer.echo(f"webhooks: {d.delivered} delivered, {d.retrying} to retry, {d.failed} failed")


@app.command("worker")
def worker_run(
    once: Annotated[
        bool, typer.Option("--once", help="Run one tick (due scans, then deliveries) and exit.")
    ] = False,
    poll: Annotated[
        float | None,
        typer.Option(
            "--poll",
            min=0.1,
            help="Seconds between ticks. Defaults to SENTINEL_WORKER_POLL_SECONDS.",
        ),
    ] = None,
    metrics_port: Annotated[
        int | None,
        typer.Option(
            "--metrics-port",
            min=1,
            max=65535,
            help="Serve Prometheus metrics on this port. Defaults to "
            "SENTINEL_WORKER_METRICS_PORT (unset: don't).",
        ),
    ] = None,
    metrics_host: Annotated[
        str, typer.Option("--metrics-host", help="Bind address for --metrics-port.")
    ] = "127.0.0.1",
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Run scheduled scans and deliver webhooks until interrupted (or once with --once).

    Several workers can share one PostgreSQL database: advisory locks keep two from
    scanning the same site, and deliveries are claimed with SKIP LOCKED.
    """
    from script_sentinel.telemetry import configure_tracing

    settings = Settings()
    keyring = _webhook_keyring(settings)  # a bad keyring stops here, with a clean message
    provider = configure_tracing(settings, service_name=f"{settings.otel_service_name}-worker")
    port = metrics_port or settings.worker_metrics_port
    if port is not None:
        from prometheus_client import start_http_server

        start_http_server(port, addr=metrics_host)

    async def main() -> None:
        engine = make_engine(_url(url), pool_pre_ping=True)
        worker = build_worker(settings, engine, keyring=keyring)
        try:
            if once:
                _print_tick(await worker.tick(), as_json=as_json)
                return
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for sig in (os_signal.SIGINT, os_signal.SIGTERM):
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.add_signal_handler(sig, stop.set)
            try:
                await worker.run(
                    stop=stop,
                    poll_seconds=poll or settings.worker_poll_seconds,
                    on_tick=lambda stats: _print_tick(stats, as_json=as_json),
                )
            finally:
                for sig in (os_signal.SIGINT, os_signal.SIGTERM):
                    with contextlib.suppress(NotImplementedError, RuntimeError):
                        loop.remove_signal_handler(sig)
        finally:
            await worker.aclose()
            await engine.dispose()

    try:
        asyncio.run(main())
    finally:
        if provider is not None:
            provider.shutdown()


# --- Evidence -----------------------------------------------------------------------------

evidence_app = typer.Typer(
    help="Export PCI DSS 6.4.3 / 11.6.1-style evidence, and verify an export later.",
    no_args_is_help=True,
)
app.add_typer(evidence_app, name="evidence")

# `sentinel evidence export --fail-on-gaps` exits with this when a check fails.
EXIT_EVIDENCE_GAPS = 7


def _when(value: str | None, option: str) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        typer.secho(
            f"error: {option} takes an ISO date or time, e.g. 2026-11-01 or "
            f"2026-11-01T00:00:00+04:00 (got {value!r})",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2) from None


def _load_document(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        typer.secho(f"error: can't read {path}: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None


def _signing_error(exc: signing.SigningError) -> typer.Exit:
    typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
    return typer.Exit(code=2)


def _signer(key_file: Path | None) -> signing.Signer | None:
    """The signer from --signing-key, else from SENTINEL_EVIDENCE_SIGNING_KEY_FILE."""
    settings = Settings()
    try:
        if key_file is not None:
            return signing.Signer(signing.load_private_key(key_file, settings.signing_passphrase()))
        return settings.make_evidence_signer()
    except signing.SigningError as exc:
        raise _signing_error(exc) from None


def _trusted_keys(paths: list[Path] | None) -> list[signing.Ed25519PublicKey]:
    try:
        return [signing.load_public_key(path) for path in paths or []]
    except signing.SigningError as exc:
        raise _signing_error(exc) from None


PublicKeys = Annotated[
    list[Path] | None,
    typer.Option(
        "--public-key",
        metavar="PEM",
        help="A trusted Ed25519 public key (repeatable): the export must be signed by one of them.",
    ),
]


def _check_counts(doc: dict[str, Any]) -> str:
    result = doc["result"]
    return f"{result['pass']} pass, {result['warn']} warn, {result['fail']} fail"


@evidence_app.command("export")
def evidence_export(
    site: str,
    since: Annotated[
        str | None, typer.Option(help="Start of the period (ISO; no timezone means UTC).")
    ] = None,
    until: Annotated[str | None, typer.Option(help="End of the period (default: now).")] = None,
    days: Annotated[
        int,
        typer.Option(min=1, max=evidence.MAX_DAYS, help="Length of the period without --since."),
    ] = evidence.DEFAULT_DAYS,
    output_format: Annotated[
        evidence.Format, typer.Option("--format", help="JSON (verifiable) or a Markdown report.")
    ] = evidence.Format.JSON,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to this file instead of stdout.")
    ] = None,
    fail_on_gaps: Annotated[
        bool,
        typer.Option(
            "--fail-on-gaps", help=f"Exit {EXIT_EVIDENCE_GAPS} when any check fails (CI gates)."
        ),
    ] = False,
    signing_key: Annotated[
        Path | None,
        typer.Option(
            "--signing-key",
            metavar="PEM",
            help="Sign the export with this Ed25519 private key "
            "(default: SENTINEL_EVIDENCE_SIGNING_KEY_FILE, if set).",
        ),
    ] = None,
    url: DatabaseURL = None,
) -> None:
    """Export a site's evidence for a period: pages, inventory, scans, findings, alerts,
    the audit trail's head, and pass/warn/fail checks. Signed when a key is given."""
    start, end = _when(since, "--since"), _when(until, "--until")
    signer = _signer(signing_key)

    async def work(session: AsyncSession) -> dict[str, Any]:
        return await evidence.build(session, site, since=start, until=end, days=days, signer=signer)

    doc = _run(url, work)
    if output_format is evidence.Format.JSON:
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    else:
        text = evidence.render_markdown(doc)
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")
        typer.echo(
            f"wrote {output_format.value} evidence for {site} "
            f"({doc['period']['since'][:10]} to {doc['period']['until'][:10]}) to {output}: "
            f"{_check_counts(doc)}; digest {doc['digest']['value']}"
            + (f"; signed by key {signer.key_id}" if signer else "")
        )
    if fail_on_gaps and evidence.has_failures(doc):
        raise typer.Exit(code=EXIT_EVIDENCE_GAPS)


@evidence_app.command("verify")
def evidence_verify(
    path: Annotated[Path, typer.Argument(metavar="FILE", help="A JSON evidence export.")],
    against_db: Annotated[
        bool,
        typer.Option(
            "--against-db",
            help="Also check the database still holds the exported audit head, unchanged.",
        ),
    ] = False,
    public_keys: PublicKeys = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Check an export's digest and signature (and, with --against-db, the audit trail).
    Exits 1 on a problem.

    Without --public-key a signature is only checked to be intact: anyone can sign a copy
    with a key of their own. Give the public key you trust to check who signed it.
    """
    trusted = _trusted_keys(public_keys)
    doc = _load_document(path)
    problems = evidence.verify_document(doc, trusted)
    if not problems and against_db:

        async def work(session: AsyncSession) -> list[str]:
            return await evidence.verify_against(session, doc)

        problems = _run(url, work)
    signature: dict[str, Any] | None = None
    if not problems and "signature" in doc:
        check = evidence.signature_check(doc, trusted)
        signature = {"key_id": check.key_id, "trusted": check.trusted}
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "file": str(path),
                    "ok": not problems,
                    "problems": problems,
                    "signature": signature,
                }
            )
        )
    elif problems:
        for problem in problems:
            typer.secho(f"{path}: {problem}", fg=typer.colors.RED, err=True)
    else:
        what = "digest verified"
        if signature is not None and signature["trusted"]:
            what += f", signed by trusted key {signature['key_id']}"
        elif signature is not None:
            what += (
                f", signature by key {signature['key_id']} intact "
                "(give --public-key to check who signed)"
            )
        else:
            what += ", not signed"
        checked = " and the database still holds its audit head" if against_db else ""
        typer.echo(f"{path}: {what}{checked} ({doc['site']['name']}, {_check_counts(doc)})")
    if problems:
        raise typer.Exit(code=1)


@evidence_app.command("render")
def evidence_render(
    path: Annotated[Path, typer.Argument(metavar="FILE", help="A JSON evidence export.")],
    public_keys: PublicKeys = None,
) -> None:
    """Print the Markdown report of a saved JSON export (after checking its digest and any
    signature)."""
    trusted = _trusted_keys(public_keys)
    doc = _load_document(path)
    problems = evidence.verify_document(doc, trusted)
    if problems:
        for problem in problems:
            typer.secho(f"{path}: {problem}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    typer.echo(evidence.render_markdown(doc), nl=False)


@evidence_app.command("keygen")
def evidence_keygen(
    path: Annotated[
        Path,
        typer.Argument(
            metavar="KEYFILE",
            help="Where to write the private key; the public key goes to KEYFILE.pub.",
        ),
    ],
) -> None:
    """Create an Ed25519 key pair for signing exports.

    The private key is written with mode 0600 (encrypted when
    SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE is set) and never overwrites a file. Give the
    .pub file to whoever verifies exports; keep the private key away from the database.
    """
    try:
        key, public_path = signing.write_key_pair(path, passphrase=Settings().signing_passphrase())
    except signing.SigningError as exc:
        raise _signing_error(exc) from None
    typer.echo(
        f"wrote {path} (private) and {public_path} (public); key id "
        f"{signing.key_id(key.public_key())}"
    )


@evidence_app.command("public-key")
def evidence_public_key(
    path: Annotated[
        Path | None,
        typer.Argument(
            metavar="KEYFILE",
            help="A private key (default: SENTINEL_EVIDENCE_SIGNING_KEY_FILE).",
        ),
    ] = None,
) -> None:
    """Print the public key (PEM) and key id of a signing key."""
    signer = _signer(path)
    if signer is None:
        typer.secho(
            "error: give a KEYFILE or set SENTINEL_EVIDENCE_SIGNING_KEY_FILE",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    typer.echo(signing.public_pem(signer.key.public_key()).decode(), nl=False)
    typer.echo(f"key id {signer.key_id}", err=True)


# --- API keys -------------------------------------------------------------------------------

keys_app = typer.Typer(
    help="Issue and revoke API keys for the REST API (talks to the database directly).",
    no_args_is_help=True,
)
app.add_typer(keys_app, name="keys")


def _key_json(key: ApiKey, sites: list[str] | None = None) -> dict[str, Any]:
    """``sites`` are a site-scoped key's sites (None or empty for an unscoped key)."""
    now = utcnow()
    return {
        "name": key.name,
        "role": key.role.value,
        "prefix": f"{auth.TOKEN_PREFIX}{key.prefix}",
        "active": auth.is_active(key, now),
        # null: every site; a list (possibly empty, once its sites are deleted): only those.
        "sites": sorted(set(sites or [])) if key.site_scoped else None,
        "created_at": _ts(key.created_at),
        "expires_at": _ts(key.expires_at),
        "last_used_at": _ts(key.last_used_at),
        "revoked_at": _ts(key.revoked_at),
    }


@keys_app.command("create")
def keys_create(
    name: Annotated[str, typer.Argument(help="The key's name; the audit trail's actor.")],
    role: Annotated[
        ApiKeyRole,
        typer.Option(
            help="reader: read everything. operator: also run scans and schedules, triage "
            "findings, test webhooks. admin: also change sites, pages, authorization "
            "decisions, policies and webhooks."
        ),
    ] = ApiKeyRole.READER,
    expires_in_days: Annotated[
        int | None, typer.Option(min=1, max=3650, help="Expire the key after this many days.")
    ] = None,
    site: Annotated[
        list[str] | None,
        typer.Option(
            "--site",
            help="Limit the key to this site (repeat for more). Without it the key reaches "
            "every site.",
        ),
    ] = None,
    token_only: Annotated[
        bool, typer.Option("--token-only", help="Print only the token (for scripts).")
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Issue a key and print its token. The token is shown once and never stored."""

    async def work(session: AsyncSession) -> tuple[dict[str, Any], str]:
        expires = timedelta(days=expires_in_days) if expires_in_days else None
        key, token = await auth.create_key(
            session, name, role, expires_in=expires, sites=site or None
        )
        return _key_json(key, site), token

    out, token = _run(url, work)
    if token_only:
        typer.echo(token)
    elif as_json:
        typer.echo(json.dumps({**out, "token": token}, indent=2))
    else:
        scope = f" for {', '.join(out['sites'])}" if out["sites"] is not None else ""
        typer.echo(f"created {out['role']} key {out['name']!r}{scope}")
        typer.echo(f"token: {token}")
        typer.echo(
            "Store it now; it is not shown again. Send it as 'Authorization: Bearer <token>'."
        )


@keys_app.command("list")
def keys_list(as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """List keys (never their tokens)."""

    async def work(session: AsyncSession) -> list[dict[str, Any]]:
        scoped = await auth.sites_of_keys(session)
        return [_key_json(k, scoped.get(k.name)) for k in await auth.list_keys(session)]

    rows = _run(url, work)
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        typer.echo("no API keys; create one with: sentinel keys create NAME --role admin")
        return
    for row in rows:
        state = "active" if row["active"] else "REVOKED" if row["revoked_at"] else "EXPIRED"
        used = row["last_used_at"] or "never"
        sites = _scope_text(row["sites"])
        typer.echo(
            f"{row['name']:<24} {row['role']:<9} {state:<8} {row['prefix']}…  last used {used}"
            f"  {sites}"
        )


def _scope_text(sites: list[str] | None) -> str:
    if sites is None:
        return "all sites"
    return f"sites: {', '.join(sites)}" if sites else "sites: none (all deleted)"


@keys_app.command("scope")
def keys_scope(
    name: Annotated[str, typer.Argument(help="The key to change.")],
    site: Annotated[
        list[str] | None,
        typer.Option("--site", help="Limit the key to this site (repeat for more)."),
    ] = None,
    all_sites: Annotated[
        bool, typer.Option("--all-sites", help="Let the key reach every site.")
    ] = False,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Change which sites a key reaches: replace its sites with --site, or lift the limit
    with --all-sites. Applies from the key's next request."""
    if bool(site) == all_sites:
        typer.secho("error: give one or more --site, or --all-sites", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    async def work(session: AsyncSession) -> dict[str, Any]:
        key = await auth.set_key_sites(session, name, None if all_sites else site)
        return _key_json(key, site)

    out = _run(url, work)
    if as_json:
        typer.echo(json.dumps(out, indent=2))
    else:
        typer.echo(f"key {out['name']!r} now reaches {_scope_text(out['sites'])}")


@keys_app.command("revoke")
def keys_revoke(
    name: Annotated[str, typer.Argument(help="The key to revoke.")],
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """Revoke a key for good. Requests with it are refused from now on."""

    async def work(session: AsyncSession) -> dict[str, Any]:
        key = await auth.revoke_key(session, name)
        sites = await auth.key_sites(session, key)
        return _key_json(key, sorted(sites) if sites is not None else None)

    out = _run(url, work)
    if as_json:
        typer.echo(json.dumps(out, indent=2))
    else:
        typer.echo(f"revoked key {out['name']!r} at {out['revoked_at']}")


# --- Signing people in --------------------------------------------------------------------

oidc_app = typer.Typer(
    help="Check the identity provider people sign in with (SENTINEL_OIDC_ISSUER).",
    no_args_is_help=True,
)
app.add_typer(oidc_app, name="oidc")


def _oidc_config(settings: Settings | None = None) -> oidc.OidcConfig | None:
    """The configured provider; a configuration error exits 2 with the reason."""
    try:
        return (settings or Settings()).oidc_config()
    except oidc.OidcConfigError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None


def _triage_sign_in(settings: Settings, keyring: Keyring | None) -> None:
    """Check the identity provider, the triage page's sign-in and its sessions as the API
    will; a configuration error exits 2 with the reason."""
    config = _oidc_config(settings)
    try:
        login = settings.triage_login_config(config)
        sessions = settings.triage_session_config(login)
    except oidc.OidcConfigError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from None
    if sessions is not None and keyring is None:
        typer.secho(
            "error: SENTINEL_TRIAGE_SESSION_HOURS needs a keyring (SENTINEL_WEBHOOK_KEYS or "
            "SENTINEL_WEBHOOK_KEYS_FILE): refresh tokens are only stored sealed",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)


@oidc_app.command("check")
def oidc_check(
    token_file: Annotated[
        str | None,
        typer.Option(
            "--token-file",
            metavar="FILE",
            help="Also check this token, as the API would ('-' reads it from stdin).",
        ),
    ] = None,
    as_json: JsonOutput = False,
) -> None:
    """Fetch the issuer's keys with the API's settings, and optionally check a token: who it
    names in the audit trail and which roles it gives.

    Exits 1 when the keys can't be fetched, or the token is refused or gives no role. The
    token is never printed.
    """
    config = _oidc_config()
    if config is None:
        typer.secho("error: SENTINEL_OIDC_ISSUER is not set", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    token: str | None = None
    if token_file is not None:
        try:
            raw = sys.stdin.read() if token_file == "-" else Path(token_file).read_text("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            typer.secho(f"error: cannot read the token: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2) from None
        token = raw.strip()

    async def work() -> tuple[list[dict[str, Any]], oidc.Identity | None]:
        verifier = oidc.TokenVerifier(config)
        try:
            keys = await verifier.keys.describe()
            return keys, await verifier.verify(token) if token is not None else None
        finally:
            await verifier.aclose()

    try:
        keys, identity = asyncio.run(work())
    except (oidc.ProviderUnavailableError, auth.AuthError) as exc:
        what = "token refused" if isinstance(exc, auth.AuthError) else "can't fetch the keys"
        typer.secho(f"error: {what}: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from None

    if as_json:
        out: dict[str, Any] = {
            "issuer": config.issuer,
            "audiences": list(config.audiences),
            "keys": keys,
        }
        if identity is not None:
            out["token"] = {
                "actor": identity.actor,
                "subject": identity.subject,
                "expires_at": _ts(datetime.fromtimestamp(identity.expires_at, UTC)),
                "roles": [
                    {"role": g.role.value, "site": g.site, "from": g.value} for g in identity.grants
                ],
            }
        typer.echo(json.dumps(out, indent=2))
    else:
        typer.echo(f"issuer    {config.issuer}")
        typer.echo(f"audience  {', '.join(config.audiences)}")
        for key in keys:
            kind = key["alg"] or key["crv"] or key["kty"]
            typer.echo(f"key       {key['kid'] or '(no key id)'}  {kind}")
        if identity is not None:
            until = datetime.fromtimestamp(identity.expires_at, UTC)
            typer.echo(f"actor     {identity.actor}")
            typer.echo(f"expires   {until:%Y-%m-%d %H:%M:%S}Z")
            for g in identity.grants:
                where = f"site {g.site}" if g.site else "every site"
                typer.echo(f"role      {g.role.value} on {where}  (from {g.value!r})")
    if identity is not None and not identity.grants:
        typer.secho(
            f"nothing in the token's {config.role_claim!r} claim is in SENTINEL_OIDC_ROLE_MAP: "
            "this person can sign in but not do anything",
            fg=typer.colors.YELLOW,
            err=True,
        )
        raise typer.Exit(code=1)


# --- Shared rate limits -------------------------------------------------------------------

limits_app = typer.Typer(
    help="Inspect the rate limit buckets the API's replicas share (SENTINEL_LIMIT_STORE=database).",
    no_args_is_help=True,
)
app.add_typer(limits_app, name="limits")


class LimitScope(enum.StrEnum):
    CSP = limitstore.CSP_SCOPE
    AUTH = limitstore.AUTH_SCOPE


@limits_app.command("list")
def limits_list(
    scope: Annotated[
        LimitScope | None,
        typer.Option(help="csp: sites' report budgets. auth: client addresses' failed keys."),
    ] = None,
    as_json: JsonOutput = False,
    url: DatabaseURL = None,
) -> None:
    """List the buckets that aren't full, the ones furthest from full first.

    An auth bucket is an address that has failed API keys recently; a csp bucket is a
    site that has sent reports recently (replicas lease its tokens in batches).
    """

    async def work(session: AsyncSession) -> list[limitstore.BucketState]:
        return await limitstore.list_buckets(session, scope=scope.value if scope else None)

    rows = _run(url, work)
    if as_json:
        typer.echo(
            json.dumps(
                [
                    {"scope": r.scope, "key": r.key, "full_in_seconds": round(r.full_in_seconds, 3)}
                    for r in rows
                ],
                indent=2,
            )
        )
        return
    if not rows:
        typer.echo("every bucket is full")
        return
    width = max(len(r.key) for r in rows)
    for r in rows:
        typer.echo(f"{r.scope:<4}  {r.key:<{width}}  full in {math.ceil(r.full_in_seconds)}s")


@limits_app.command("clear")
def limits_clear(
    scope: Annotated[LimitScope, typer.Argument(help="csp or auth.")],
    key: Annotated[str, typer.Argument(help="The site name (csp) or client address (auth).")],
    url: DatabaseURL = None,
) -> None:
    """Refill one bucket, e.g. to let an address you've fixed try its key again now.

    Replicas notice within SENTINEL_LIMIT_SYNC_SECONDS. Tokens a replica already leased
    from a csp bucket stay with it.
    """

    async def work(session: AsyncSession) -> bool:
        return await limitstore.clear(session, scope.value, key)

    if _run(url, work):
        typer.echo(f"refilled the {scope.value} bucket for {key!r}")
    else:
        typer.echo(f"the {scope.value} bucket for {key!r} is already full")


@limits_app.command("prune")
def limits_prune(as_json: JsonOutput = False, url: DatabaseURL = None) -> None:
    """Delete the buckets that are full again (the worker does this on every tick)."""

    async def work(session: AsyncSession) -> int:
        return await limitstore.prune(session)

    deleted = _run(url, work)
    if as_json:
        typer.echo(json.dumps({"deleted": deleted}))
    else:
        typer.echo(f"deleted {deleted} full bucket{'s' if deleted != 1 else ''}")
