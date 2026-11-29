"""The CSP builder: suggesting a policy, comparing policies, and the rollout checklist."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel import authorization, csp_builder, scanner, sites, violations
from script_sentinel.csp_builder import (
    Context,
    FromReports,
    Granularity,
    Item,
    Options,
    PageState,
    ReportGroup,
    Status,
)
from script_sentinel.csp_policy import body_digests
from script_sentinel.db.models import (
    ApprovalScope,
    AuthorizationStatus,
    ChangePolicy,
    CspBlockedKind,
    CspDisposition,
    Finding,
    PolicyKind,
    ScanTrigger,
    Script,
    ScriptKind,
    Severity,
    Site,
    utcnow,
)
from script_sentinel.fetch import PageFetcher
from script_sentinel.sites import NotFoundError, ValidationError
from script_sentinel.violations import IngestLimits
from tests.conftest import FixtureSite

SHOP = "https://shop.test"
CHECKOUT = f"{SHOP}/checkout"
HOME = f"{SHOP}/"


# --- Pure: hand-built contexts ---------------------------------------------------------------


def _item(
    locator: str,
    *,
    page: str = CHECKOUT,
    status: AuthorizationStatus = AuthorizationStatus.APPROVED,
    body: str | None = None,
    nonce: str | None = None,
    pinned: bool = False,
    integrity: str | None = None,
    payment: bool = True,
    importmap: bool = False,
) -> Item:
    inline = body is not None
    return Item(
        page_url=page,
        payment_page=payment,
        script_id=uuid.uuid5(uuid.NAMESPACE_URL, locator),
        locator=locator,
        kind=ScriptKind.INLINE if inline else ScriptKind.EXTERNAL,
        status=status,
        pinned=pinned,
        url=None if inline else locator,
        integrity=integrity,
        nonce_digest=hashlib.sha256(nonce.encode()).hexdigest()[:16] if nonce else None,
        digests=body_digests(body) if body is not None else {},
        sha384=hashlib.sha384((body or locator).encode()).hexdigest(),
        importmap=importmap,
    )


def _page(
    url: str = CHECKOUT,
    *items: Item,
    payment: bool = True,
    scanned: bool = True,
    enforced: list[str] | None = None,
    report_only: list[str] | None = None,
) -> PageState:
    return PageState(
        url=url,
        payment_page=payment,
        scanned_at=utcnow() if scanned else None,
        enforced=enforced or [],
        report_only=report_only or [],
        items=list(items),
    )


def _group(
    directive: str,
    blocked: str,
    count: int = 10,
    *,
    kind: CspBlockedKind = CspBlockedKind.URL,
    document: str = CHECKOUT,
    host: str | None = None,
) -> ReportGroup:
    if kind is CspBlockedKind.URL and host is None:
        host = blocked.split("/")[2].split(":")[0]
    return ReportGroup(
        directive=directive,
        blocked=blocked,
        kind=kind,
        host=host,
        disposition=CspDisposition.REPORT,
        document_url=document,
        count=count,
    )


def _ctx(
    *pages: PageState,
    reports: list[ReportGroup] | None = None,
    flagged: dict[str, str] | None = None,
    reports_ever: int | None = None,
) -> Context:
    reports = reports or []
    return Context(
        site=Site(name="shop", allowed_origins=[SHOP]),
        pages=list(pages),
        reports=reports,
        flagged_hosts=flagged or {},
        window_start=utcnow() - timedelta(hours=168),
        hours=168,
        reports_ever=sum(r.count for r in reports) if reports_ever is None else reports_ever,
    )


def _sources(suggestion: csp_builder.Suggestion, directive: str) -> list[str]:
    return [s.source for s in suggestion.directives.get(directive, [])]


def test_suggest_from_the_approved_inventory_only() -> None:
    ctx = _ctx(
        _page(
            CHECKOUT,
            _item(f"{SHOP}/js/app.js"),
            _item("https://cdn.vendor.test/sdk/v3/pay.js", pinned=True),
            _item("https://pay.psp.test:8443/elements.js", pinned=True, integrity="sha384-x"),
            _item(f"{CHECKOUT}#inline-1", body="init();"),
            _item(f"{CHECKOUT}#inline-2", body='{"imports": {}}', importmap=True),
            _item("https://tags.test/t.js", status=AuthorizationStatus.PENDING),
            _item("https://bad.test/x.js", status=AuthorizationStatus.REJECTED),
        ),
        _page(
            HOME,
            _item(f"{SHOP}/js/app.js", page=HOME, payment=False),
            _item("https://tags.test/t.js", page=HOME, status=AuthorizationStatus.PENDING),
            payment=False,
        ),
    )
    suggestion = csp_builder.suggest(ctx, Options(), public_url="https://sentinel.test/")
    script_src = _sources(suggestion, "script-src")
    assert script_src[:3] == ["'self'", "https://cdn.vendor.test", "https://pay.psp.test:8443"]
    assert len(script_src) == 5
    assert all(s.startswith("'sha384-") for s in script_src[3:])
    details = {s.source: s.detail for s in suggestion.directives["script-src"]}
    assert details["'self'"] == [f"approved: {SHOP}/js/app.js"]
    assert any("import map" in d for d in (d for ds in details.values() for d in ds))
    assert "upgrade-insecure-requests" in suggestion.directives
    assert suggestion.reporting_endpoint == "https://sentinel.test/v1/reports/csp/shop"
    text = suggestion.policy_text()
    assert text.startswith("default-src 'self'; script-src 'self' https://cdn.vendor.test")
    assert text.endswith(
        "upgrade-insecure-requests; report-uri https://sentinel.test/v1/reports/csp/shop; "
        "report-to csp"
    )
    assert suggestion.headers()["Reporting-Endpoints"] == (
        'csp="https://sentinel.test/v1/reports/csp/shop"'
    )
    assert [(e.locator, e.status.value, e.pages, e.payment_page) for e in suggestion.excluded] == [
        ("https://bad.test/x.js", "rejected", [CHECKOUT], True),
        ("https://tags.test/t.js", "pending", [CHECKOUT, HOME], True),
    ]
    assert suggestion.excluded[0].effect.startswith("blocked once enforced")
    assert suggestion.excluded[1].effect.startswith("would be blocked")
    # The pinned vendor without integrity gets SRI advice; the one with integrity doesn't.
    assert [(s.locator, s.integrity.startswith("sha384-")) for s in suggestion.sri] == [
        ("https://cdn.vendor.test/sdk/v3/pay.js", True)
    ]
    assert suggestion.warnings == []
    out = suggestion.to_dict()
    assert out["policy"] == text
    assert [d["name"] for d in out["directives"]][:2] == ["default-src", "script-src"]
    json.dumps(out)  # serializable


def test_suggest_without_scripts_or_scans() -> None:
    suggestion = csp_builder.suggest(_ctx(_page(scanned=False)), Options())
    assert _sources(suggestion, "script-src") == ["'none'"]
    assert suggestion.warnings == [
        "no successful scan yet: the script inventory is empty",
        "report-uri is a path on the page's own origin: set SENTINEL_PUBLIC_URL (or pass "
        "report_uri) so browsers reach this collector",
    ]
    assert _sources(suggestion, "report-uri") == ["/v1/reports/csp/shop"]


def test_granularity_nonce_mode_and_odd_urls() -> None:
    page = _page(
        "http://shop.test/checkout",
        _item("http://shop.test/js/app.js", page="http://shop.test/checkout"),
        _item("https://cdn.test/lib/v1/a;b.js", page="http://shop.test/checkout"),
        _item("https://[2001:db8::1]/x.js", page="http://shop.test/checkout"),
        _item(
            "http://shop.test/checkout#inline-1",
            page="http://shop.test/checkout",
            body="a",
            nonce="n",
        ),
    )
    by_dir = csp_builder.suggest(_ctx(page), Options(granularity=Granularity.DIRECTORY))
    assert _sources(by_dir, "script-src")[:2] == [
        "http://shop.test/js/",
        "https://cdn.test/lib/v1/",
    ]
    assert by_dir.warnings == [
        "https://[2001:db8::1]/x.js can't be expressed as a CSP host source",
        "report-uri is a path on the page's own origin: set SENTINEL_PUBLIC_URL (or pass "
        "report_uri) so browsers reach this collector",
    ]
    assert "upgrade-insecure-requests" not in by_dir.directives  # an http page
    by_url = csp_builder.suggest(
        _ctx(page), Options(granularity=Granularity.URL, nonce=True, report_uri="https://r.test/c")
    )
    assert _sources(by_url, "script-src") == [
        "'nonce-{nonce}'",
        "http://shop.test/js/app.js",
        "https://cdn.test/lib/v1/a%3Bb.js",
    ]
    assert _sources(by_url, "report-uri") == ["https://r.test/c"]


def test_options_are_validated() -> None:
    ctx = _ctx(_page())
    for options, message in [
        (Options(hours=0), "hours must be between"),
        (Options(min_reports=0), "min_reports must be at least 1"),
        (Options(report_uri="/relative"), "report_uri must be an absolute"),
        (Options(report_uri="https://x.test/a;b"), "report_uri must be"),
    ]:
        with pytest.raises(ValidationError, match=message):
            csp_builder.suggest(ctx, options)
    with pytest.raises(NotFoundError, match="is not registered"):
        csp_builder.suggest(ctx, Options(page="https://shop.test/nope"))


def test_report_derived_sources_and_why_others_are_left_out() -> None:
    reports = [
        _group("img-src", "https://img.cdn.test/a.png", 4),
        _group("img-src", "https://img.cdn.test/b.png", 3),  # 7 together
        _group("img-src", f"{SHOP}/logo.png", 50),  # same origin as the page
        _group("style-src-elem", "inline", 9, kind=CspBlockedKind.KEYWORD),
        _group("font-src", "data:", 6, kind=CspBlockedKind.SCHEME),
        _group("connect-src", "https://api.vendor.test/v1", 30),
        _group("connect-src", "https://collect.skim.test/c", 99),
        _group("img-src", "https://px.skim.test/p.gif", 99),
        _group("frame-src", "data:", 8, kind=CspBlockedKind.SCHEME),
        _group("script-src-elem", "https://cdn.unknown.test/w.js", 12),
        _group("script-src-elem", f"{SHOP}/js/new.js", 3),  # same origin: inventory's job
        _group("script-src-attr", "inline", 5, kind=CspBlockedKind.KEYWORD),
        _group("script-src", "eval", 5, kind=CspBlockedKind.KEYWORD),
        _group("img-src", "https://rare.test/x.png", 2),
        _group("img-src", "https://[2001:db8::2]/x.png", 20, host="2001:db8::2"),
        _group("connect-src", "inline", 5, kind=CspBlockedKind.KEYWORD),
        _group("worker-src", "eval", 5, kind=CspBlockedKind.KEYWORD),
        _group("object-src", "https://flash.test/x.swf", 9),
        _group("img-src", "", 4, kind=CspBlockedKind.NONE),
        _group("img-src", "https://img.cdn.test/c.png", 40, document=HOME),
    ]
    ctx = _ctx(
        _page(), _page(HOME, payment=False), reports=reports, flagged={"px.skim.test": "f-1"}
    )
    suggestion = csp_builder.suggest(ctx, Options())
    assert _sources(suggestion, "img-src") == ["'self'", "https://img.cdn.test"]
    img = {s.source: s for s in suggestion.directives["img-src"]}
    assert img["https://img.cdn.test"].reports == 47
    assert img["'self'"].origin == "baseline"
    assert _sources(suggestion, "style-src") == ["'self'", "'unsafe-inline'"]
    assert _sources(suggestion, "font-src") == ["'self'", "data:"]
    assert "connect-src" not in suggestion.directives
    assert any("style-src 'unsafe-inline' came from reports" in w for w in suggestion.warnings)
    reasons = {(c.directive, c.source): c.reason for c in suggestion.candidates}
    assert reasons == {
        ("connect-src", "https://api.vendor.test"): "connect-src can carry data out; include it "
        "with from_reports=all",
        ("connect-src", "https://collect.skim.test"): "connect-src can carry data out; include "
        "it with from_reports=all",
        ("img-src", "https://px.skim.test"): "the host appears in high-severity finding f-1",
        ("frame-src", "data:"): "data: is not suggested for frame-src",
        ("script-src", "https://cdn.unknown.test"): "script sources come from the approved "
        "inventory only; scan and approve it",
        ("script-src", "'unsafe-inline'"): "script sources come from the approved inventory "
        "only; scan and approve it",
        ("script-src", "'unsafe-eval'"): "script sources come from the approved inventory "
        "only; scan and approve it",
        ("img-src", "https://rare.test"): "fewer than 5 reports in the window",
        ("img-src", "https://[2001:db8::2]/x.png"): "CSP host sources can't name this URL",
        ("connect-src", "'unsafe-inline'"): "inline code outside style-src is never suggested",
        ("worker-src", "'unsafe-eval'"): "eval is never suggested: remove the code that needs it",
        ("object-src", "https://flash.test"): "object-src is never widened from reports",
    }
    assert suggestion.candidates[0].reports == 99  # most reported first

    everything = csp_builder.suggest(ctx, Options(from_reports=FromReports.ALL, min_reports=1))
    assert _sources(everything, "connect-src") == [
        "'self'",
        "https://api.vendor.test",
        "https://collect.skim.test",
    ]
    assert "https://rare.test" in _sources(everything, "img-src")
    nothing = csp_builder.suggest(ctx, Options(from_reports=FromReports.NONE))
    assert "img-src" not in nothing.directives
    assert any(c.reason == "report-derived sources are turned off" for c in nothing.candidates)
    json.dumps(suggestion.to_dict())
    assert suggestion.to_dict()["candidates"][0]["reason"].startswith("connect-src")
    # A page-scoped suggestion only counts reports about that page.
    checkout = csp_builder.suggest(ctx, Options(page=CHECKOUT))
    assert next(s for s in checkout.directives["img-src"] if s.source != "'self'").reports == 7


def test_compare_tallies_breakage_and_gaps() -> None:
    nonce = "static-nonce"
    page = _page(
        CHECKOUT,
        _item(f"{SHOP}/js/app.js"),
        _item("https://cdn.vendor.test/pay.js"),
        _item(f"{CHECKOUT}#inline-1", body="init();", nonce=nonce),
        _item(f"{CHECKOUT}#inline-2", body="{}", importmap=True),
        _item("https://tags.test/t.js", status=AuthorizationStatus.PENDING),
        enforced=["script-src *; object-src 'none'; base-uri 'self'; report-uri /r"],
        report_only=[f"script-src 'self' https://cdn.vendor.test 'nonce-{nonce}', img-src 'self'"],
    )
    ctx = _ctx(
        page,
        _page(HOME, payment=False, scanned=False),
        reports=[
            _group("img-src", "https://img.test/a.png", 3),
            _group("script-src-elem", "https://cdn.unknown.test/w.js", 6),
            _group("script-src-elem", "inline", 2, kind=CspBlockedKind.KEYWORD),
        ],
    )
    suggestion = csp_builder.suggest(ctx, Options(nonce=True))
    comparison = csp_builder.compare(ctx, suggestion, candidate="script-src 'self'; bogus-x 1")
    summary = {k: v.to_dict() for k, v in comparison.summary.items()}
    assert summary["enforced"]["approved_blocked"] == [
        f"{CHECKOUT}#inline-1",
        f"{CHECKOUT}#inline-2",
    ]
    assert summary["enforced"]["unapproved_allowed"] == [f"https://tags.test/t.js on {CHECKOUT}"]
    assert summary["report_only"]["approved_blocked"] == [f"{CHECKOUT}#inline-2"]
    assert summary["report_only"]["unapproved_allowed"] == []
    assert summary["suggested"]["approved_blocked"] == []
    assert summary["candidate"]["approved_blocked"] == [
        "https://cdn.vendor.test/pay.js on https://shop.test/checkout",
        f"{CHECKOUT}#inline-1",
        f"{CHECKOUT}#inline-2",
    ]
    assert comparison.candidate_warnings == ["unknown directive bogus-x"]
    first = comparison.pages[0]
    assert first.weaknesses["enforced"] == ["script-src allows * (any host)"]
    assert (
        "no base-uri: an injected <base> can redirect relative script URLs"
        in (first.weaknesses["report_only"])
    )
    assert [d.directive for d in first.diff] == [
        "script-src",
        "object-src",
        "base-uri",
        "report-uri",
    ]
    verdicts = {v.locator: v for v in first.scripts}
    assert verdicts[f"{CHECKOUT}#inline-2"].outcomes["report_only"].outcome.value == "blocked"
    assert comparison.pages[1].scripts == []
    assert comparison.pages[1].weaknesses == {"enforced": [], "report_only": []}
    # With a nonce in script-src, a reported script might have carried it: unknown.
    reports = comparison.reports["suggested"].to_dict()
    assert (reports["allowed"], reports["blocked"], reports["unknown"]) == (0, 3, 8)
    assert reports["top_blocked"] == [
        {"directive": "img-src", "blocked": "https://img.test/a.png", "reports": 3}
    ]
    candidate = comparison.reports["candidate"]
    assert (candidate.allowed, candidate.blocked) == (3, 8)
    out = comparison.to_dict()
    json.dumps(out)
    assert out["pages"][0]["scripts"][0]["outcomes"]["suggested"]["outcome"] == "allowed"


def test_compare_counts_unknowns_and_validates_candidates() -> None:
    page = _page(
        CHECKOUT,
        Item(  # an inline block whose body wasn't kept: only its SHA-384 is known
            page_url=CHECKOUT,
            payment_page=True,
            script_id=uuid.uuid4(),
            locator=f"{CHECKOUT}#inline-1",
            kind=ScriptKind.INLINE,
            status=AuthorizationStatus.APPROVED,
            pinned=False,
            url=None,
            integrity=None,
            nonce_digest=None,
            digests={"sha384": hashlib.sha384(b"x").digest()},
            sha384=hashlib.sha384(b"x").hexdigest(),
        ),
        enforced=["script-src 'sha256-AAAA'"],
    )
    ctx = _ctx(page, reports=[_group("script-src-elem", "::odd", 1, kind=CspBlockedKind.OTHER)])
    suggestion = csp_builder.suggest(ctx, Options())
    comparison = csp_builder.compare(ctx, suggestion)
    assert comparison.summary["enforced"].unknown == [f"{CHECKOUT}#inline-1"]
    assert "candidate" not in comparison.summary
    assert comparison.reports["suggested"].unknown == 1
    with pytest.raises(ValidationError, match="no directives"):
        csp_builder.compare(ctx, suggestion, candidate=" , ;")
    with pytest.raises(ValidationError, match="limited to"):
        csp_builder.compare(ctx, suggestion, candidate="a" * 9000)


def test_digests_without_a_kept_body() -> None:
    digest = hashlib.sha384(b"x").hexdigest()
    assert csp_builder._digests(digest, None) == {"sha384": bytes.fromhex(digest)}
    assert csp_builder._digests(None, None) == {}
    assert csp_builder._digests(digest, "x").keys() == {"sha256", "sha384", "sha512"}


def _steps(checklist: csp_builder.Checklist) -> dict[str, csp_builder.Step]:
    return {s.id: s for s in checklist.steps}


def _checklist(ctx: Context, **options: object) -> csp_builder.Checklist:
    suggestion = csp_builder.suggest(ctx, Options(**options))  # type: ignore[arg-type]
    return csp_builder.checklist(ctx, suggestion, csp_builder.compare(ctx, suggestion))


def test_checklist_for_a_site_starting_out() -> None:
    page = _page(
        CHECKOUT,
        _item("https://tags.test/t.js", status=AuthorizationStatus.PENDING),
        _item("https://cdn.vendor.test/pay.js", pinned=True),
    )
    page.nonces, page.previous_nonces = {"aaa"}, {"aaa"}
    ctx = _ctx(page, _page(HOME, payment=False, scanned=False), reports_ever=0)
    checklist = _checklist(ctx)
    steps = _steps(checklist)
    assert {k: s.status for k, s in steps.items()} == {
        "inventory.scanned": Status.WARN,
        "inventory.authorized": Status.FAIL,
        "report_only.deployed": Status.FAIL,
        "reporting.configured": Status.PASS,
        "reporting.receiving": Status.WARN,
        "policy.covers_inventory": Status.TODO,
        "policy.blocks_unapproved": Status.TODO,
        "reports.explained": Status.PASS,
        "inline.nonces_rotate": Status.FAIL,
        "policy.strict": Status.TODO,
        "sri.pinned": Status.WARN,
        "enforce": Status.TODO,
    }
    assert steps["inventory.scanned"].items == [HOME]
    assert steps["inventory.authorized"].items == [f"https://tags.test/t.js on {CHECKOUT}"]
    assert steps["enforce"].detail == (
        "Fix first: inventory.authorized, report_only.deployed, inline.nonces_rotate"
    )
    assert not checklist.ready_to_enforce
    out = checklist.to_dict()
    assert out["counts"] == {"pass": 2, "warn": 3, "fail": 3, "todo": 4}
    assert out["ready_to_enforce"] is False


def test_checklist_for_a_site_ready_to_enforce_and_one_enforcing() -> None:
    app = _item(f"{SHOP}/js/app.js")
    report_only = (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; "
        "report-uri https://sentinel.test/r"
    )
    page = _page(CHECKOUT, app, report_only=[report_only])
    page.nonces, page.previous_nonces = {"aaa"}, {"bbb"}
    ctx = _ctx(
        page,
        _page(HOME, app, payment=False),
        reports=[
            _group("img-src", f"{SHOP}/a.png"),
            _group("script-src-elem", f"{SHOP}/js/app.js"),
        ],
    )
    steps = _steps(_checklist(ctx))
    assert all(s.status is Status.PASS for k, s in steps.items() if k != "enforce"), steps
    assert steps["enforce"].status is Status.TODO
    assert steps["enforce"].detail.startswith("Nothing above fails")

    enforcing = _page(CHECKOUT, app, enforced=[report_only])
    checklist = _checklist(_ctx(enforcing, reports_ever=3))
    assert _steps(checklist)["enforce"].status is Status.PASS
    assert checklist.ready_to_enforce


def test_checklist_flags_breakage_gaps_weak_and_unreported_policies() -> None:
    page = _page(
        CHECKOUT,
        *[_item(f"https://v{i}.test/x.js") for i in range(25)],
        _item("https://tags.test/t.js", status=AuthorizationStatus.REJECTED),
        report_only=["script-src https://tags.test 'unsafe-inline'"],
    )
    steps = _steps(
        _checklist(_ctx(page, reports=[_group("script-src-elem", "https://w.test/a.js")]))
    )
    assert steps["reporting.configured"].status is Status.FAIL
    assert steps["reporting.configured"].items == [CHECKOUT]
    assert steps["policy.covers_inventory"].status is Status.FAIL
    assert steps["policy.covers_inventory"].items[-1] == "… and 5 more"
    assert len(steps["policy.covers_inventory"].items) == 21
    assert steps["policy.blocks_unapproved"].status is Status.WARN
    assert steps["policy.strict"].status is Status.WARN
    assert steps["reports.explained"].items == [
        f"script-src-elem https://w.test/a.js on {CHECKOUT} (10 reports)"
    ]
    assert steps["inventory.authorized"].status is Status.PASS  # rejected is a decision
    no_pages = _steps(_checklist(_ctx()))
    assert no_pages["inventory.scanned"].status is Status.FAIL
    assert no_pages["inventory.scanned"].detail == "The site has no pages registered."


# --- Against a real scan ---------------------------------------------------------------------

NONCE_HTML = """<html><head>
<script nonce="{nonce}">window.cfg = {{a: 1}};</script>
<script type="importmap">{{"imports": {{}}}}</script>
<script src="/js/app.js"></script>
<script src="{vendor}"></script>
<script src="{tags}"></script>
</head></html>"""


class Shop:
    def __init__(self, site: FixtureSite, cdn: FixtureSite) -> None:
        self.site, self.cdn = site, cdn
        self.vendor = cdn.url("/sdk/v3/pay.js")
        self.tags = cdn.url("/tags/t.js")
        cdn.set("/sdk/v3/pay.js", "pay();", content_type="text/javascript")
        cdn.set("/tags/t.js", "track();", content_type="text/javascript")
        site.set("/js/app.js", "app();", content_type="text/javascript")
        self.checkout("n0nce-1")

    def checkout(self, nonce: str) -> None:
        html = NONCE_HTML.format(nonce=nonce, vendor=self.vendor, tags=self.tags)
        self.site.set(
            "/checkout",
            html,
            content_security_policy_report_only=(
                f"script-src 'self' {self.cdn.origin} 'nonce-{nonce}'; report-uri /csp"
            ),
        )


@pytest.fixture
def shop(fixture_site: FixtureSite, cdn: FixtureSite) -> Shop:
    return Shop(fixture_site, cdn)


async def _scan(session: AsyncSession) -> None:
    async with PageFetcher() as fetcher:
        await scanner.scan_site(session, "shop", fetcher, trigger=ScanTrigger.CLI)
    await session.commit()


async def test_builder_against_a_scanned_site(session: AsyncSession, shop: Shop) -> None:
    origin = shop.site.origin
    await sites.create_site(session, name="shop", allowed_origins=[origin], scan_interval_hours=24)
    checkout = shop.site.url("/checkout")
    await sites.add_page(session, "shop", url=checkout, payment_page=True)
    await sites.add_page(session, "shop", url=shop.site.url("/never"))
    await _scan(session)
    # First-party code by origin, the vendor pinned by hand, inline blocks one by one; the
    # tag manager stays pending.
    await authorization.create_policy(
        session,
        "shop",
        kind=PolicyKind.ORIGIN,
        match=origin,
        actor="t",
        justification="first party",
        change=ChangePolicy.EXPECTED_TO_CHANGE,
    )
    scripts = {s.locator: s for s in await scanner.list_scripts(session, "shop")}
    await authorization.approve_script(
        session, "shop", scripts[shop.vendor].id, actor="t", justification="PSP"
    )
    for script in scripts.values():
        if script.kind is ScriptKind.INLINE:
            await authorization.approve_script(
                session,
                "shop",
                script.id,
                actor="t",
                justification="inline",
                scope=ApprovalScope.ANY_VERSION,
            )
    await session.commit()
    await _scan(session)  # same nonce again
    session.add(
        Finding(
            site_id=scripts[shop.vendor].site_id,
            kind="script.changed",
            severity=Severity.CRITICAL,
            title="skimmer",
            detail={"hosts_added": ["collect.skim.test", 7], "hidden_hosts": ["PX.skim.test"]},
        )
    )
    payload = [
        {
            "type": "csp-violation",
            "body": {
                "documentURL": checkout,
                "effectiveDirective": directive,
                "blockedURL": blocked,
                "disposition": "report",
            },
        }
        for directive, blocked in [
            ("img-src", "https://img.cdn.test/a.png"),
            ("img-src", "https://px.skim.test/p.gif"),
            ("script-src-elem", "https://w.unknown.test/w.js"),
        ]
    ] * 5
    await violations.ingest_payload(
        session,
        "shop",
        json.dumps(payload).encode(),
        "application/reports+json",
        limits=IngestLimits(max_reports=100),
    )
    await session.commit()

    ctx = await csp_builder.load(session, "shop")
    assert ctx.flagged_hosts == {
        "collect.skim.test": ctx.flagged_hosts["collect.skim.test"],
        "px.skim.test": ctx.flagged_hosts["collect.skim.test"],
    }
    assert ctx.reports_ever == 15
    by_url = {p.url: p for p in ctx.pages}
    assert by_url[shop.site.url("/never")].scanned_at is None
    state = by_url[checkout]
    assert state.report_only == [
        f"script-src 'self' {shop.cdn.origin} 'nonce-n0nce-1'; report-uri /csp"
    ]
    assert state.nonces == state.previous_nonces != set()
    items = {i.locator: i for i in state.items}
    assert items[f"{checkout}#inline-1"].digests.keys() == {"sha256", "sha384", "sha512"}
    assert items[f"{checkout}#inline-2"].importmap
    assert items[shop.vendor].pinned
    assert not items[shop.site.url("/js/app.js")].pinned
    assert items[shop.tags].status is AuthorizationStatus.PENDING

    suggestion = csp_builder.suggest(ctx, Options())
    assert _sources(suggestion, "script-src")[:2] == ["'self'", shop.cdn.origin]
    assert _sources(suggestion, "img-src") == ["'self'", "https://img.cdn.test"]
    assert [c.source for c in suggestion.candidates] == [
        "https://px.skim.test",
        "https://w.unknown.test",
    ]
    assert [s.locator for s in suggestion.sri] == [shop.vendor]
    assert [e.locator for e in suggestion.excluded] == [shop.tags]

    comparison = csp_builder.compare(ctx, suggestion)
    # Enforcing the deployed report-only policy would block the import map (no nonce), and
    # it lets the pending tag run because it allows the whole CDN origin.
    assert comparison.summary["report_only"].approved_blocked == [f"{checkout}#inline-2"]
    assert comparison.summary["report_only"].unapproved_allowed == [f"{shop.tags} on {checkout}"]
    assert comparison.summary["suggested"].approved_blocked == []

    steps = _steps(csp_builder.checklist(ctx, suggestion, comparison))
    assert steps["inline.nonces_rotate"].status is Status.FAIL
    assert steps["policy.covers_inventory"].items == [f"{checkout}#inline-2"]
    assert steps["reports.explained"].status is Status.WARN

    # A fresh nonce per response fixes the nonce step.
    shop.checkout("n0nce-2")
    await _scan(session)
    ctx = await csp_builder.load(session, "shop")
    steps = _steps(_checklist(ctx))
    assert steps["inline.nonces_rotate"].status is Status.PASS


async def test_load_unknown_site_and_scripts_without_bodies(
    session: AsyncSession, shop: Shop
) -> None:
    with pytest.raises(NotFoundError):
        await csp_builder.load(session, "nope")
    await sites.create_site(
        session, name="shop", allowed_origins=[shop.site.origin], scan_interval_hours=24
    )
    # A page without inline scripts, whose vendor script can't be fetched.
    shop.site.page("/plain", f'<script src="{shop.vendor}"></script>')
    await sites.add_page(session, "shop", url=shop.site.url("/plain"), payment_page=True)
    shop.cdn.set("/sdk/v3/pay.js", "gone", status=500)
    await _scan(session)
    await session.execute(update(Script).values(status=AuthorizationStatus.APPROVED))
    await session.commit()
    ctx = await csp_builder.load(session, "shop")
    items = {i.locator: i for i in ctx.pages[0].items}
    assert items[shop.vendor].sha384 is None
    suggestion = csp_builder.suggest(ctx, Options())
    assert suggestion.sri == []  # nothing to pin without a body
