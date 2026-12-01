"""Building a Content-Security-Policy from what a site is known to run.

Three views over the same data, all read-only:

* :func:`suggest` writes a policy from the **approved inventory** of each page's latest
  successful scan, plus the **CSP reports** of a recent window for the directives the
  inventory knows nothing about (images, styles, fonts, …). Every source in it says where
  it came from, and what was left out says why.
* :func:`compare` takes each page's deployed policies (enforced, ``<meta>`` and
  report-only, from the same snapshot) and the suggestion, and decides for every script on
  the page whether each policy would let it run. An approved script that a policy blocks
  is a breakage waiting to happen; a pending or rejected one that it allows is a gap.
* :func:`checklist` turns both into a rollout checklist: what has to be true before
  switching from ``Content-Security-Policy-Report-Only`` to ``Content-Security-Policy``.

Two rules keep the suggestion from undoing the monitoring:

* Script directives take sources **only from the approved inventory**. A host that shows up
  in reports but not in the inventory is listed as a candidate, never added: an allowlist
  built from what browsers were asked to load would allowlist the skimmer too.
* Report-derived sources for other directives need ``min_reports`` reports in the window,
  are limited to "passive" directives by default (connect-src and form-action carry data
  out, so they are opt-in), and a host that a high or critical finding mentions is never
  added.
"""

from __future__ import annotations

import enum
import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote, urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from script_sentinel import csp_policy
from script_sentinel.authorization import load_policies
from script_sentinel.csp_policy import Outcome, Policy, ScriptElement, Url
from script_sentinel.db.models import (
    ApprovalScope,
    AuthorizationStatus,
    ChangePolicy,
    CspBlockedKind,
    CspDisposition,
    CspViolation,
    Finding,
    Page,
    PageSnapshot,
    ScriptDiscovery,
    ScriptKind,
    ScriptObservation,
    ScriptType,
    ScriptVersion,
    Severity,
    Site,
    SnapshotOutcome,
    sri_from_sha384_hex,
    utcnow,
)
from script_sentinel.sites import NotFoundError, ValidationError, get_site

DEFAULT_WINDOW_HOURS = 24 * 7
MAX_WINDOW_HOURS = 24 * 90
DEFAULT_MIN_REPORTS = 5
MAX_CANDIDATE_POLICY_CHARS = 8192

# Directives that only load content into the page. connect-src, form-action and worker-src
# can carry data out (or run code), so report-derived sources for them are opt-in.
PASSIVE_DIRECTIVES = frozenset(
    {"img-src", "style-src", "font-src", "media-src", "frame-src", "manifest-src"}
)
# Never taken from reports: scripts come from the inventory, and these stay fixed.
NEVER_FROM_REPORTS = frozenset({"script-src", "object-src", "base-uri", "default-src"})
# Where a scheme source (data:, blob:) taken from reports is acceptable.
SCHEMES_FROM_REPORTS = {
    "data": frozenset({"img-src", "font-src", "media-src"}),
    "blob": frozenset({"img-src", "media-src", "worker-src"}),
}
BASELINE: dict[str, list[str]] = {
    "default-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'self'"],
}


class Granularity(enum.StrEnum):
    ORIGIN = "origin"  # https://cdn.vendor.test
    DIRECTORY = "directory"  # https://cdn.vendor.test/payments/v3/
    URL = "url"  # https://cdn.vendor.test/payments/v3/elements.js


class FromReports(enum.StrEnum):
    NONE = "none"
    PASSIVE = "passive"
    ALL = "all"


@dataclass(frozen=True, slots=True)
class Options:
    page: str | None = None  # only this page's scripts (a checkout-only policy)
    granularity: Granularity = Granularity.ORIGIN
    nonce: bool = False  # cover nonce-carrying scripts with a per-response nonce
    from_reports: FromReports = FromReports.PASSIVE
    min_reports: int = DEFAULT_MIN_REPORTS
    hours: int = DEFAULT_WINDOW_HOURS
    report_uri: str | None = None  # where browsers send reports; default: the collector

    def validate(self) -> Options:
        if not 1 <= self.hours <= MAX_WINDOW_HOURS:
            raise ValidationError(f"hours must be between 1 and {MAX_WINDOW_HOURS}")
        if self.min_reports < 1:
            raise ValidationError("min_reports must be at least 1")
        if self.report_uri is not None:
            parts = urlsplit(self.report_uri)
            if (
                parts.scheme not in ("http", "https")
                or not parts.netloc
                or any(c in self.report_uri for c in " ;,'\"")
            ):
                raise ValidationError("report_uri must be an absolute http(s) URL")
        return self


# --- What the database knows -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Item:
    """One script on one page, as the page's latest successful scan saw it."""

    page_url: str
    payment_page: bool
    script_id: uuid.UUID
    locator: str
    kind: ScriptKind
    status: AuthorizationStatus
    pinned: bool  # approved for its exact bodies only
    url: str | None  # external scripts: the URL the page referenced
    integrity: str | None
    nonce_digest: str | None
    digests: dict[str, bytes]  # inline blocks
    sha384: str | None  # the body this page got, if known
    importmap: bool = False
    discovery: ScriptDiscovery = ScriptDiscovery.STATIC

    @property
    def inline(self) -> bool:
        return self.kind is ScriptKind.INLINE

    def element(self) -> ScriptElement:
        return ScriptElement(
            inline=self.inline,
            url=self.url,
            nonce_digest=self.nonce_digest,
            integrity=self.integrity,
            digests=self.digests,
            parser_inserted=self.discovery is ScriptDiscovery.STATIC,
            module_import=self.discovery is ScriptDiscovery.IMPORTED,
        )


@dataclass(slots=True)
class PageState:
    url: str
    payment_page: bool
    scanned_at: datetime | None  # the latest successful scan, None if there is none
    enforced: list[str] = field(default_factory=list)  # header values and <meta> policies
    report_only: list[str] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)
    # Nonce digests seen in this scan and the successful one before it.
    nonces: set[str] = field(default_factory=set)
    previous_nonces: set[str] = field(default_factory=set)

    @property
    def origin(self) -> Url | None:
        return csp_policy.parse_url(self.url)

    def enforced_policies(self) -> list[Policy]:
        return [p for value in self.enforced for p in csp_policy.parse_header(value)]

    def report_only_policies(self) -> list[Policy]:
        return [p for value in self.report_only for p in csp_policy.parse_header(value)]


@dataclass(frozen=True, slots=True)
class ReportGroup:
    directive: str
    blocked: str
    kind: CspBlockedKind
    host: str | None
    disposition: CspDisposition
    document_url: str
    count: int


@dataclass(slots=True)
class Context:
    site: Site
    pages: list[PageState]
    reports: list[ReportGroup]  # groups seen in the window
    flagged_hosts: dict[str, str]  # host -> the finding that mentions it
    window_start: datetime
    hours: int
    reports_ever: int  # every report the collector has counted for the site


def _digests(sha384_hex: str | None, content: str | None) -> dict[str, bytes]:
    if content is not None:
        return csp_policy.body_digests(content)
    return {"sha384": bytes.fromhex(sha384_hex)} if sha384_hex else {}


async def load(
    session: AsyncSession, site_name: str, *, hours: int = DEFAULT_WINDOW_HOURS
) -> Context:
    """Everything the three views need, in a handful of queries."""
    site = await get_site(session, site_name)
    policies = {p.id: p for p in await load_policies(session, site.id)}
    pages = list(
        await session.scalars(select(Page).where(Page.site_id == site.id).order_by(Page.url))
    )
    # The two latest successful snapshots per page: the latest is the inventory, the one
    # before only tells whether nonces change between responses.
    ranked = (
        select(
            PageSnapshot.id,
            func.row_number()
            .over(partition_by=PageSnapshot.page_id, order_by=PageSnapshot.fetched_at.desc())
            .label("rank"),
        )
        .join(Page, Page.id == PageSnapshot.page_id)
        .where(Page.site_id == site.id, PageSnapshot.outcome == SnapshotOutcome.OK)
        .subquery()
    )
    snapshots = list(
        await session.scalars(
            select(PageSnapshot)
            .join(ranked, ranked.c.id == PageSnapshot.id)
            .where(ranked.c.rank <= 2)
            .order_by(PageSnapshot.fetched_at.desc())
            .options(
                selectinload(PageSnapshot.observations).selectinload(ScriptObservation.script),
                selectinload(PageSnapshot.observations)
                .selectinload(ScriptObservation.version)
                .load_only(ScriptVersion.sha384),
            )
        )
    )
    # Inline bodies are small and needed for SHA-256/512 hash sources; external bodies can
    # be megabytes and aren't needed at all.
    inline_versions = {
        o.version_id
        for snap in snapshots
        for o in snap.observations
        if o.version_id is not None and o.script.kind is ScriptKind.INLINE
    }
    contents: dict[uuid.UUID, str | None] = {}
    if inline_versions:
        rows = await session.execute(
            select(ScriptVersion.id, ScriptVersion.content).where(
                ScriptVersion.id.in_(inline_versions)
            )
        )
        contents = {row.id: row.content for row in rows}
    by_page: dict[uuid.UUID, list[PageSnapshot]] = defaultdict(list)
    for snap in snapshots:
        assert snap.page_id is not None
        by_page[snap.page_id].append(snap)
    states: list[PageState] = []
    for page in pages:
        snaps = by_page.get(page.id, [])
        state = PageState(page.url, page.payment_page, snaps[0].fetched_at if snaps else None)
        if snaps:
            latest = snaps[0]
            state.enforced = [
                *latest.security_headers.get("content-security-policy", []),
                *latest.meta_csp,
            ]
            state.report_only = list(
                latest.security_headers.get("content-security-policy-report-only", [])
            )
            for obs in latest.observations:
                script = obs.script
                policy = policies.get(script.policy_id) if script.policy_id else None
                content = contents.get(obs.version_id) if obs.version_id else None
                sha384 = obs.inline_sha384 or (obs.version.sha384 if obs.version else None)
                state.items.append(
                    Item(
                        page_url=page.url,
                        payment_page=page.payment_page,
                        script_id=script.id,
                        locator=script.locator,
                        kind=script.kind,
                        status=script.status,
                        pinned=(
                            script.approval_scope is ApprovalScope.PINNED
                            if script.decision is not None
                            else policy is not None and policy.change is ChangePolicy.PINNED
                        ),
                        # External locators are the URL (minus any cache-busting query a
                        # policy drops, which CSP ignores anyway).
                        url=None if script.kind is ScriptKind.INLINE else script.locator,
                        integrity=obs.integrity,
                        nonce_digest=obs.nonce_digest,
                        digests=(
                            _digests(obs.inline_sha384, content)
                            if script.kind is ScriptKind.INLINE
                            else {}
                        ),
                        sha384=sha384,
                        importmap=obs.script_type is ScriptType.IMPORTMAP,
                        discovery=obs.discovery,
                    )
                )
            state.nonces = {o.nonce_digest for o in latest.observations if o.nonce_digest}
            if len(snaps) > 1:
                state.previous_nonces = {
                    o.nonce_digest for o in snaps[1].observations if o.nonce_digest
                }
        states.append(state)
    window_start = utcnow() - timedelta(hours=hours)
    groups = await session.scalars(
        select(CspViolation).where(
            CspViolation.site_id == site.id, CspViolation.last_seen_at >= window_start
        )
    )
    reports = [
        ReportGroup(
            directive=g.effective_directive,
            blocked=g.blocked,
            kind=g.blocked_kind,
            host=g.blocked_host,
            disposition=g.disposition,
            document_url=g.document_url,
            count=g.count,
        )
        for g in groups
    ]
    reports_ever = int(
        await session.scalar(
            select(func.coalesce(func.sum(CspViolation.count), 0)).where(
                CspViolation.site_id == site.id
            )
        )
        or 0
    )
    return Context(
        site=site,
        pages=states,
        reports=reports,
        flagged_hosts=await _flagged_hosts(session, site.id),
        window_start=window_start,
        hours=hours,
        reports_ever=reports_ever,
    )


async def _flagged_hosts(session: AsyncSession, site_id: uuid.UUID) -> dict[str, str]:
    """Hosts that a high or critical finding mentions, whatever its status: a resolved
    skimmer finding doesn't make its collection host safe to allowlist."""
    rows = await session.scalars(
        select(Finding).where(
            Finding.site_id == site_id,
            Finding.severity.in_([Severity.HIGH, Severity.CRITICAL]),
        )
    )
    flagged: dict[str, str] = {}
    for finding in rows:
        detail = finding.detail or {}
        for key in ("hosts_added", "hidden_hosts"):
            for host in detail.get(key) or []:
                if isinstance(host, str):
                    flagged.setdefault(host.lower(), str(finding.id))
    return flagged


# --- Suggesting a policy -----------------------------------------------------------------------


@dataclass(slots=True)
class SourceOrigin:
    source: str
    origin: str  # baseline, inventory, nonce, reports or reporting
    detail: list[str] = field(default_factory=list)
    reports: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "origin": self.origin,
            "detail": self.detail,
            "reports": self.reports,
        }


@dataclass(frozen=True, slots=True)
class Excluded:
    locator: str
    status: AuthorizationStatus
    pages: list[str]
    payment_page: bool

    @property
    def effect(self) -> str:
        if self.status is AuthorizationStatus.REJECTED:
            return "blocked once enforced (rejected)"
        return "would be blocked once enforced: approve or remove it first"

    def to_dict(self) -> dict[str, Any]:
        return {
            "locator": self.locator,
            "status": self.status.value,
            "pages": self.pages,
            "payment_page": self.payment_page,
            "effect": self.effect,
        }


@dataclass(frozen=True, slots=True)
class Candidate:
    """Something reports asked for that the suggestion doesn't include, and why."""

    directive: str
    source: str
    reports: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive,
            "source": self.source,
            "reports": self.reports,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class SriAdvice:
    locator: str
    integrity: str
    pages: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"locator": self.locator, "integrity": self.integrity, "pages": self.pages}


@dataclass(slots=True)
class Suggestion:
    site: str
    options: Options
    directives: dict[str, list[SourceOrigin]]
    excluded: list[Excluded]
    candidates: list[Candidate]
    sri: list[SriAdvice]
    warnings: list[str]
    reporting_endpoint: str
    window_start: datetime

    def policy_text(self) -> str:
        return csp_policy.serialize(
            {name: [s.source for s in sources] for name, sources in _ordered(self.directives)}
        )

    def policy(self) -> Policy:
        return csp_policy.parse_policy(self.policy_text())

    def headers(self) -> dict[str, str]:
        """Ready to paste: deploy report-only first, enforce once the checklist passes."""
        text = self.policy_text()
        return {
            "Reporting-Endpoints": f'csp="{self.reporting_endpoint}"',
            "Content-Security-Policy-Report-Only": text,
            "Content-Security-Policy": text,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "site": self.site,
            "page": self.options.page,
            "granularity": self.options.granularity.value,
            "nonce": self.options.nonce,
            "from_reports": self.options.from_reports.value,
            "min_reports": self.options.min_reports,
            "hours": self.options.hours,
            "window_start": self.window_start.isoformat(),
            "policy": self.policy_text(),
            "headers": self.headers(),
            "directives": [
                {"name": name, "sources": [s.to_dict() for s in sources]}
                for name, sources in _ordered(self.directives)
            ],
            "excluded": [e.to_dict() for e in self.excluded],
            "candidates": [c.to_dict() for c in self.candidates],
            "sri": [s.to_dict() for s in self.sri],
            "warnings": self.warnings,
        }


_SOURCE_RANK = {
    csp_policy.SourceKind.KEYWORD: 0,
    csp_policy.SourceKind.NONCE: 1,
    csp_policy.SourceKind.WILDCARD: 2,
    csp_policy.SourceKind.SCHEME: 3,
    csp_policy.SourceKind.HOST: 4,
    csp_policy.SourceKind.HASH: 5,
}


def _source_rank(source: SourceOrigin) -> int:
    parsed = csp_policy.parse_source(source.source)
    return _SOURCE_RANK[parsed.kind] if parsed is not None else len(_SOURCE_RANK)


def _ordered(directives: dict[str, list[SourceOrigin]]) -> list[tuple[str, list[SourceOrigin]]]:
    """Directives in the conventional order; within one, keywords and nonces first, then
    scheme and host sources, then hashes (stable within each kind)."""
    order = [
        n.split(" ", 1)[0] for n in csp_policy.serialize({n: [] for n in directives}).split("; ")
    ]
    return [(name, sorted(directives[name], key=_source_rank)) for name in order]


def _host_source(url: str, granularity: Granularity) -> str | None:
    """A host source for ``url`` at the given granularity, or None if CSP can't name it."""
    parsed = csp_policy.parse_url(url)
    if parsed is None or parsed.scheme not in ("http", "https", "ws", "wss") or ":" in parsed.host:
        return None  # CSP host sources can't name IPv6 literals
    authority = parsed.host
    if parsed.port is not None and parsed.port != csp_policy.default_port(parsed.scheme):
        authority += f":{parsed.port}"
    base = f"{parsed.scheme}://{authority}"
    if granularity is Granularity.ORIGIN:
        return base
    path = parsed.path
    if granularity is Granularity.DIRECTORY:
        path = path[: path.rfind("/") + 1]
    # ';' and ',' end a directive or a policy; percent-encode them (and anything unusual).
    return base + quote(path, safe="/-._~!$&'()*+=:@%")


def _same_origin(a: Url | None, b: Url | None) -> bool:
    return (
        a is not None
        and b is not None
        and (a.scheme, a.host, a.effective_port) == (b.scheme, b.host, b.effective_port)
    )


def reporting_endpoint(site: str, report_uri: str | None, public_url: str | None) -> str:
    if report_uri:
        return report_uri
    base = (public_url or "").rstrip("/")
    return f"{base}/v1/reports/csp/{quote(site, safe='')}"


class _Builder:
    def __init__(self) -> None:
        self.directives: dict[str, list[SourceOrigin]] = {}

    def add(
        self, directive: str, source: str, origin: str, detail: str | None = None, reports: int = 0
    ) -> None:
        sources = self.directives.setdefault(directive, [])
        existing = next((s for s in sources if s.source == source), None)
        if existing is None:
            existing = SourceOrigin(source, origin)
            sources.append(existing)
        if detail is not None and detail not in existing.detail:
            existing.detail.append(detail)
        existing.reports += reports

    def has(self, directive: str) -> bool:
        return directive in self.directives


def suggest(ctx: Context, options: Options, *, public_url: str | None = None) -> Suggestion:
    """A policy for the site (or one page) from its approved inventory and recent reports."""
    options = options.validate()
    if options.page is not None and options.page not in {p.url for p in ctx.pages}:
        raise NotFoundError(f"page {options.page!r} is not registered for site {ctx.site.name!r}")
    pages = [p for p in ctx.pages if options.page is None or p.url == options.page]
    warnings: list[str] = []
    if not any(p.scanned_at for p in pages):
        warnings.append("no successful scan yet: the script inventory is empty")
    builder = _Builder()
    for name, values in BASELINE.items():
        for value in values:
            builder.add(name, value, "baseline")

    # Scripts: only what is approved, as the latest scan of each page saw it.
    excluded: dict[uuid.UUID, Excluded] = {}
    sri: dict[uuid.UUID, SriAdvice] = {}
    for page in pages:
        for item in page.items:
            if item.status is not AuthorizationStatus.APPROVED:
                prior = excluded.get(item.script_id)
                excluded[item.script_id] = Excluded(
                    item.locator,
                    item.status,
                    [*(prior.pages if prior else []), page.url],
                    item.payment_page or bool(prior and prior.payment_page),
                )
                continue
            _add_script(builder, page, item, options, warnings)
            if (
                not item.inline
                and item.pinned
                and item.integrity is None
                and item.sha384 is not None
                and not _same_origin(csp_policy.parse_url(item.url or ""), page.origin)
            ):
                prior_sri = sri.get(item.script_id)
                sri[item.script_id] = SriAdvice(
                    item.locator,
                    sri_from_sha384_hex(item.sha384),
                    [*(prior_sri.pages if prior_sri else []), page.url],
                )
    if not builder.has("script-src"):
        builder.add("script-src", "'none'", "baseline", "no approved scripts")
    else:
        _warn_overbroad(builder, pages, warnings)

    candidates = _from_reports(builder, ctx, pages, options, warnings)

    endpoint = reporting_endpoint(ctx.site.name, options.report_uri, public_url)
    if not endpoint.startswith("http"):
        warnings.append(
            "report-uri is a path on the page's own origin: set SENTINEL_PUBLIC_URL (or pass "
            "report_uri) so browsers reach this collector"
        )
    builder.add("report-uri", endpoint, "reporting")
    builder.add("report-to", "csp", "reporting", "the csp endpoint in Reporting-Endpoints")
    origins = [p.origin for p in pages if p.origin is not None]
    if origins and all(o.scheme == "https" for o in origins):
        builder.directives["upgrade-insecure-requests"] = []
    return Suggestion(
        site=ctx.site.name,
        options=options,
        directives=dict(_ordered(builder.directives)),
        excluded=sorted(excluded.values(), key=lambda e: e.locator),
        candidates=sorted(candidates, key=lambda c: (-c.reports, c.directive, c.source)),
        sri=sorted(sri.values(), key=lambda s: s.locator),
        warnings=warnings,
        reporting_endpoint=endpoint,
        window_start=ctx.window_start,
    )


def _add_script(
    builder: _Builder, page: PageState, item: Item, options: Options, warnings: list[str]
) -> None:
    if options.nonce and item.nonce_digest is not None:
        builder.add("script-src", csp_policy.NONCE_PLACEHOLDER, "nonce", item.locator)
        return
    if item.inline:
        sha384 = item.digests.get("sha384")
        if sha384 is None:  # pragma: no cover - every inline observation has a digest
            return
        what = "import map" if item.importmap else "inline script"
        builder.add(
            "script-src",
            csp_policy.hash_source("sha384", sha384),
            "inventory",
            f"approved {what}: {item.locator}",
        )
        return
    url = csp_policy.parse_url(item.url or "")
    if _same_origin(url, page.origin) and options.granularity is Granularity.ORIGIN:
        builder.add("script-src", "'self'", "inventory", f"approved: {item.locator}")
        return
    source = _host_source(item.url or "", options.granularity)
    if source is None:
        warnings.append(f"{item.locator} can't be expressed as a CSP host source")
        return
    builder.add("script-src", source, "inventory", f"approved: {item.locator}")


def _warn_overbroad(builder: _Builder, pages: Sequence[PageState], warnings: list[str]) -> None:
    """Name the unapproved scripts that an approved script's source lets in anyway (a
    pending tag on the same CDN origin as an approved library)."""
    policy = csp_policy.parse_policy(
        csp_policy.serialize({"script-src": [s.source for s in builder.directives["script-src"]]})
    )
    seen: set[str] = set()
    for page in pages:
        for item in page.items:
            if item.status is AuthorizationStatus.APPROVED or item.locator in seen:
                continue
            check = csp_policy.check_script(policy, item.element(), page.origin)
            if check.outcome is Outcome.ALLOWED:
                seen.add(item.locator)
                warnings.append(
                    f"{item.locator} is {item.status.value} but script-src still allows it "
                    "(it shares a source with an approved script); a finer granularity "
                    "(directory or url) keeps it out"
                )


def _report_target(directive: str) -> str | None:
    """The directive a report-derived source goes into, or None for script directives."""
    if directive.startswith("script-src"):
        return None
    if directive in ("style-src-elem", "style-src-attr"):
        return "style-src"
    return directive


def _from_reports(
    builder: _Builder,
    ctx: Context,
    pages: Sequence[PageState],
    options: Options,
    warnings: list[str],
) -> list[Candidate]:
    page_urls = {p.url for p in pages}
    tallies: dict[tuple[str, str], int] = defaultdict(int)
    reasons: dict[tuple[str, str], str] = {}
    for group in ctx.reports:
        if options.page is not None and group.document_url not in page_urls:
            continue
        key, reason = _report_source(group, ctx, options)
        if key is None:
            continue
        tallies[key] += group.count
        if reason is not None:
            reasons[key] = reason
    candidates: list[Candidate] = []
    for (directive, source), count in sorted(tallies.items()):
        if (directive, source) in reasons:
            candidates.append(Candidate(directive, source, count, reasons[(directive, source)]))
            continue
        if count < options.min_reports:
            candidates.append(
                Candidate(
                    directive,
                    source,
                    count,
                    f"fewer than {options.min_reports} reports in the window",
                )
            )
            continue
        if not builder.has(directive):
            # An explicit directive no longer falls back to default-src: keep its sources.
            for value in [s.source for s in builder.directives["default-src"]]:
                builder.add(directive, value, "baseline", "copied from default-src")
        builder.add(directive, source, "reports", f"{count} reports", reports=count)
        if source == "'unsafe-inline'":
            warnings.append(
                "style-src 'unsafe-inline' came from reports: injected styles will apply; "
                "move inline styles to files or hashes when you can"
            )
    return candidates


def _report_source(
    group: ReportGroup, ctx: Context, options: Options
) -> tuple[tuple[str, str] | None, str | None]:
    """The (directive, source) a report asks for and, if it can't be added, why."""
    target = _report_target(group.directive)
    unexpressible: str | None = None
    if group.kind is CspBlockedKind.URL:
        document = csp_policy.parse_url(group.document_url)
        if _same_origin(csp_policy.parse_url(group.blocked), document):
            source = "'self'"
        else:
            named = _host_source(group.blocked, Granularity.ORIGIN)
            source = named or group.blocked
            if named is None:
                unexpressible = "CSP host sources can't name this URL"
    elif group.kind is CspBlockedKind.SCHEME:
        source = group.blocked
    elif group.kind is CspBlockedKind.KEYWORD and group.blocked == "inline":
        source = "'unsafe-inline'"
    elif group.kind is CspBlockedKind.KEYWORD and group.blocked in ("eval", "wasm-eval"):
        source = "'unsafe-eval'" if group.blocked == "eval" else "'wasm-unsafe-eval'"
    else:
        return None, None
    directive = target or "script-src"
    key = (directive, source)
    if target is None:
        if source == "'self'":
            return None, None  # same-origin scripts are covered by the inventory
        return key, "script sources come from the approved inventory only; scan and approve it"
    if unexpressible is not None:
        return key, unexpressible
    if source in ("'unsafe-eval'", "'wasm-unsafe-eval'"):
        return key, "eval is never suggested: remove the code that needs it"
    if source == "'unsafe-inline'" and directive != "style-src":
        return key, "inline code outside style-src is never suggested"
    if group.host and group.host in ctx.flagged_hosts:
        return key, f"the host appears in high-severity finding {ctx.flagged_hosts[group.host]}"
    if group.kind is CspBlockedKind.SCHEME:
        scheme = source.rstrip(":")
        if directive not in SCHEMES_FROM_REPORTS.get(scheme, frozenset()):
            return key, f"{source} is not suggested for {directive}"
    if directive in NEVER_FROM_REPORTS:
        return key, f"{directive} is never widened from reports"
    if options.from_reports is FromReports.NONE:
        return key, "report-derived sources are turned off"
    if options.from_reports is FromReports.PASSIVE and directive not in PASSIVE_DIRECTIVES:
        return key, f"{directive} can carry data out; include it with from_reports=all"
    return key, None


# --- Comparing policies ------------------------------------------------------------------------

POLICY_SETS = ("enforced", "report_only", "suggested", "candidate")


@dataclass(frozen=True, slots=True)
class ScriptVerdicts:
    locator: str
    kind: ScriptKind
    status: AuthorizationStatus
    outcomes: dict[str, csp_policy.Check]

    def to_dict(self) -> dict[str, Any]:
        return {
            "locator": self.locator,
            "kind": self.kind.value,
            "status": self.status.value,
            "outcomes": {
                name: {
                    "outcome": c.outcome.value,
                    "directive": c.directive,
                    "reason": c.reason,
                }
                for name, c in self.outcomes.items()
            },
        }


@dataclass(slots=True)
class PageComparison:
    url: str
    payment_page: bool
    scanned_at: datetime | None
    enforced: list[str]
    report_only: list[str]
    weaknesses: dict[str, list[str]]
    diff: list[csp_policy.DirectiveDiff]  # report-only (a) against enforced (b)
    scripts: list[ScriptVerdicts]

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "payment_page": self.payment_page,
            "scanned_at": self.scanned_at.isoformat() if self.scanned_at else None,
            "enforced": self.enforced,
            "report_only": self.report_only,
            "weaknesses": self.weaknesses,
            "diff": [d.to_dict() for d in self.diff],
            "scripts": [s.to_dict() for s in self.scripts],
        }


@dataclass(slots=True)
class Tally:
    approved_blocked: list[str] = field(default_factory=list)  # breakage
    unapproved_allowed: list[str] = field(default_factory=list)  # gaps
    unknown: list[str] = field(default_factory=list)
    scripts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "scripts": self.scripts,
            "approved_blocked": self.approved_blocked,
            "unapproved_allowed": self.unapproved_allowed,
            "unknown": self.unknown,
        }


@dataclass(slots=True)
class ReportImpact:
    allowed: int = 0
    blocked: int = 0
    unknown: int = 0
    top_blocked: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "blocked": self.blocked,
            "unknown": self.unknown,
            "top_blocked": self.top_blocked,
        }


@dataclass(slots=True)
class Comparison:
    site: str
    suggested: str
    candidate: str | None
    candidate_warnings: list[str]
    pages: list[PageComparison]
    summary: dict[str, Tally]
    reports: dict[str, ReportImpact]

    def to_dict(self) -> dict[str, Any]:
        return {
            "site": self.site,
            "suggested": self.suggested,
            "candidate": self.candidate,
            "candidate_warnings": self.candidate_warnings,
            "pages": [p.to_dict() for p in self.pages],
            "summary": {name: t.to_dict() for name, t in self.summary.items()},
            "reports": {name: r.to_dict() for name, r in self.reports.items()},
        }


def parse_candidate(text: str) -> list[Policy]:
    if len(text) > MAX_CANDIDATE_POLICY_CHARS:
        raise ValidationError(
            f"a candidate policy is limited to {MAX_CANDIDATE_POLICY_CHARS} chars"
        )
    policies = csp_policy.parse_header(text)
    if not policies or not any(p.directives for p in policies):
        raise ValidationError("the candidate policy has no directives")
    return policies


def compare(ctx: Context, suggestion: Suggestion, candidate: str | None = None) -> Comparison:
    """Every script of every page against every policy, and recent reports against the
    suggested and candidate policies."""
    candidate_policies = parse_candidate(candidate) if candidate is not None else None
    suggested = [suggestion.policy()]
    sets = ["enforced", "report_only", "suggested"] + (["candidate"] if candidate else [])
    summary = {name: Tally() for name in sets}
    pages: list[PageComparison] = []
    for page in ctx.pages:
        enforced, report_only = page.enforced_policies(), page.report_only_policies()
        by_set: dict[str, list[Policy] | None] = {
            "enforced": enforced or None,
            "report_only": report_only or None,
            "suggested": suggested,
            "candidate": candidate_policies,
        }
        verdicts: list[ScriptVerdicts] = []
        for item in page.items:
            outcomes: dict[str, csp_policy.Check] = {}
            for name in sets:
                policies = by_set[name]
                if policies is None:
                    continue
                check = csp_policy.check_scripts(policies, item.element(), page.origin)
                outcomes[name] = check
                _tally(summary[name], item, check)
            verdicts.append(ScriptVerdicts(item.locator, item.kind, item.status, outcomes))
        pages.append(
            PageComparison(
                url=page.url,
                payment_page=page.payment_page,
                scanned_at=page.scanned_at,
                enforced=page.enforced,
                report_only=page.report_only,
                weaknesses={
                    "enforced": _weaknesses(enforced),
                    "report_only": _weaknesses(report_only),
                },
                diff=csp_policy.diff(
                    report_only[0] if report_only else Policy(),
                    enforced[0] if enforced else Policy(),
                ),
                scripts=verdicts,
            )
        )
    reports = {"suggested": _report_impact(ctx, suggested)}
    if candidate_policies is not None:
        reports["candidate"] = _report_impact(ctx, candidate_policies)
    return Comparison(
        site=ctx.site.name,
        suggested=suggestion.policy_text(),
        candidate=candidate,
        candidate_warnings=[w for p in candidate_policies or [] for w in p.warnings],
        pages=pages,
        summary=summary,
        reports=reports,
    )


def _weaknesses(policies: Sequence[Policy]) -> list[str]:
    if not policies:
        return []
    found: list[str] = []
    for policy in policies:
        for weakness in csp_policy.weaknesses(policy):
            if weakness not in found:
                found.append(weakness)
    return found


def _label(item: Item) -> str:
    """The locator, plus the page unless the locator already names it (inline blocks)."""
    if item.locator.startswith(item.page_url + "#"):
        return item.locator
    return f"{item.locator} on {item.page_url}"


def _tally(tally: Tally, item: Item, check: csp_policy.Check) -> None:
    tally.scripts += 1
    label = _label(item)
    if check.outcome is Outcome.UNKNOWN:
        tally.unknown.append(label)
    elif item.status is AuthorizationStatus.APPROVED and check.outcome is Outcome.BLOCKED:
        tally.approved_blocked.append(label)
    elif item.status is not AuthorizationStatus.APPROVED and check.outcome is Outcome.ALLOWED:
        tally.unapproved_allowed.append(label)


def _report_impact(ctx: Context, policies: Sequence[Policy]) -> ReportImpact:
    impact = ReportImpact()
    blocked: dict[tuple[str, str], int] = defaultdict(int)
    for group in ctx.reports:
        check = csp_policy.check_resources(
            policies,
            group.directive,
            group.blocked,
            group.kind.value,
            csp_policy.parse_url(group.document_url),
        )
        if check.outcome is Outcome.ALLOWED:
            impact.allowed += group.count
        elif check.outcome is Outcome.BLOCKED:
            impact.blocked += group.count
            blocked[(group.directive, group.blocked)] += group.count
        else:
            impact.unknown += group.count
    impact.top_blocked = [
        {"directive": d, "blocked": b, "reports": n}
        for (d, b), n in sorted(blocked.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    ]
    return impact


# --- The rollout checklist ---------------------------------------------------------------------


class Status(enum.StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    TODO = "todo"


@dataclass(frozen=True, slots=True)
class Step:
    id: str
    title: str
    status: Status
    detail: str
    items: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status.value,
            "detail": self.detail,
            "items": self.items,
        }


@dataclass(slots=True)
class Checklist:
    site: str
    steps: list[Step]

    @property
    def ready_to_enforce(self) -> bool:
        return not any(s.status is Status.FAIL for s in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "site": self.site,
            "ready_to_enforce": self.ready_to_enforce,
            "counts": {s.value: sum(1 for x in self.steps if x.status is s) for s in Status},
            "steps": [s.to_dict() for s in self.steps],
        }


def _limited(items: Iterable[str], limit: int = 20) -> list[str]:
    items = list(items)
    return items[:limit] + ([f"… and {len(items) - limit} more"] if len(items) > limit else [])


def checklist(ctx: Context, suggestion: Suggestion, comparison: Comparison) -> Checklist:
    """What has to be true before a site enforces its policy, in rollout order."""
    steps: list[Step] = []
    payment = [p for p in ctx.pages if p.payment_page]
    focus = payment or ctx.pages

    unscanned = [p.url for p in ctx.pages if p.scanned_at is None]
    steps.append(
        Step(
            "inventory.scanned",
            "Every page has a successful scan",
            Status.FAIL
            if any(p.scanned_at is None for p in payment) or not ctx.pages
            else Status.WARN
            if unscanned
            else Status.PASS,
            "The policy is built from the latest successful scan of each page."
            if ctx.pages
            else "The site has no pages registered.",
            _limited(unscanned),
        )
    )

    pending_items = [
        i for p in ctx.pages for i in p.items if i.status is AuthorizationStatus.PENDING
    ]
    pending = [_label(i) for i in pending_items]
    pending_payment = any(i.payment_page for i in pending_items)
    steps.append(
        Step(
            "inventory.authorized",
            "Every script is approved or rejected (PCI DSS 6.4.3)",
            Status.FAIL if pending_payment else Status.WARN if pending else Status.PASS,
            "Pending scripts are left out of the suggestion, so enforcing it blocks them."
            if pending
            else "Nothing is waiting for a decision.",
            _limited(pending),
        )
    )

    without_policy = [p.url for p in focus if p.scanned_at and not (p.enforced or p.report_only)]
    steps.append(
        Step(
            "report_only.deployed",
            "Payment pages serve a report-only (or enforced) policy"
            if payment
            else "Pages serve a report-only (or enforced) policy",
            Status.FAIL if without_policy else Status.PASS,
            "Deploy the suggestion as Content-Security-Policy-Report-Only first; it reports "
            "what it would block without breaking anything."
            if without_policy
            else "Every scanned page serves a policy.",
            _limited(without_policy),
        )
    )

    unreported = [
        p.url
        for p in focus
        if (p.enforced or p.report_only)
        and not any(
            "report-uri" in pol.directives or "report-to" in pol.directives
            for pol in [*p.enforced_policies(), *p.report_only_policies()]
        )
    ]
    steps.append(
        Step(
            "reporting.configured",
            "Deployed policies report violations",
            Status.FAIL if unreported else Status.PASS,
            f"Add report-uri {suggestion.reporting_endpoint} (and report-to csp with a "
            "Reporting-Endpoints header)."
            if unreported
            else "Every deployed policy names a report-uri or report-to endpoint.",
            _limited(unreported),
        )
    )

    steps.append(
        Step(
            "reporting.receiving",
            "The collector is receiving reports",
            Status.PASS if ctx.reports_ever else Status.WARN,
            f"{sum(g.count for g in ctx.reports)} reports in the last {ctx.hours}h."
            if ctx.reports_ever
            else "No report has ever arrived for this site. A quiet policy and a broken "
            "report-uri look the same: trigger a test violation to tell them apart.",
        )
    )

    breakage = _deployed_breakage(comparison)
    has_deployed = any(p.enforced or p.report_only for p in ctx.pages)
    steps.append(
        Step(
            "policy.covers_inventory",
            "The deployed policies allow every approved script",
            Status.FAIL if breakage else Status.PASS if has_deployed else Status.TODO,
            "Enforcing would block these approved scripts; the suggestion allows them."
            if breakage
            else "No approved script would be blocked."
            if has_deployed
            else "Nothing deployed yet.",
            _limited(breakage),
        )
    )

    gaps = sorted(
        set(comparison.summary["enforced"].unapproved_allowed)
        | set(comparison.summary["report_only"].unapproved_allowed)
    )
    steps.append(
        Step(
            "policy.blocks_unapproved",
            "The deployed policies block scripts nobody approved",
            Status.WARN if gaps else Status.PASS if has_deployed else Status.TODO,
            "These pending or rejected scripts would still run under the deployed policy."
            if gaps
            else "Nothing unapproved slips through."
            if has_deployed
            else "Nothing deployed yet.",
            _limited(gaps),
        )
    )

    unexplained = _unexplained_script_reports(ctx, suggestion)
    steps.append(
        Step(
            "reports.explained",
            "Script violations in the window are explained by the inventory",
            Status.WARN if unexplained else Status.PASS,
            "Browsers were asked to run these and the inventory doesn't know them: a missed "
            "page, a script injected at runtime, or something that shouldn't be there."
            if unexplained
            else f"No unexplained script violations in the last {ctx.hours}h.",
            _limited(unexplained),
        )
    )

    static = [
        p.url for p in ctx.pages if p.nonces and p.previous_nonces and p.nonces & p.previous_nonces
    ]
    steps.append(
        Step(
            "inline.nonces_rotate",
            "Nonces change on every response",
            Status.FAIL if static else Status.PASS,
            "The same nonce came back in two scans: anyone who reads it once can reuse it, so "
            "it protects nothing. Generate a fresh random nonce per response."
            if static
            else "No nonce was seen twice.",
            _limited(static),
        )
    )

    weak = sorted(
        {
            f"{p.url}: {w}"
            for p in comparison.pages
            for w in [*p.weaknesses["enforced"], *p.weaknesses["report_only"]]
        }
    )
    steps.append(
        Step(
            "policy.strict",
            "The deployed policies have no obvious weaknesses",
            Status.WARN if weak else Status.PASS if has_deployed else Status.TODO,
            "Compare them with the suggestion." if weak else "Nothing stands out.",
            _limited(weak),
        )
    )

    steps.append(
        Step(
            "sri.pinned",
            "Pinned third-party scripts carry an integrity attribute",
            Status.WARN if suggestion.sri else Status.PASS,
            "These scripts are approved for one exact body; with integrity the browser refuses "
            "any other body instead of waiting for the next scan."
            if suggestion.sri
            else "Every pinned third-party script is integrity-checked by the browser.",
            _limited(f"{s.locator} integrity={s.integrity}" for s in suggestion.sri),
        )
    )

    enforced_everywhere = any(p.scanned_at for p in focus) and all(
        p.enforced for p in focus if p.scanned_at
    )
    blockers = [s.id for s in steps if s.status is Status.FAIL]
    if enforced_everywhere and not blockers:
        status, detail = Status.PASS, "Pages enforce a policy that allows every approved script."
    elif blockers:
        status, detail = Status.TODO, "Fix first: " + ", ".join(blockers)
    else:
        status, detail = (
            Status.TODO,
            "Nothing above fails: serve the policy as Content-Security-Policy and keep a "
            "report-only copy for trying the next change.",
        )
    steps.append(Step("enforce", "Enforce the policy", status, detail))
    return Checklist(ctx.site.name, steps)


def _deployed_breakage(comparison: Comparison) -> list[str]:
    """Approved scripts a deployed policy blocks: enforced ones are blocked today, and a
    report-only one is what switching it to enforcement would break."""
    return sorted(
        set(comparison.summary["enforced"].approved_blocked)
        | set(comparison.summary["report_only"].approved_blocked)
    )


def _unexplained_script_reports(ctx: Context, suggestion: Suggestion) -> list[str]:
    policy = [suggestion.policy()]
    out: dict[str, int] = defaultdict(int)
    for group in ctx.reports:
        if not group.directive.startswith("script-src"):
            continue
        check = csp_policy.check_resources(
            policy,
            group.directive,
            group.blocked,
            group.kind.value,
            csp_policy.parse_url(group.document_url),
        )
        if check.outcome is Outcome.BLOCKED:
            out[f"{group.directive} {group.blocked} on {group.document_url}"] += group.count
    return [f"{k} ({n} reports)" for k, n in sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))]
