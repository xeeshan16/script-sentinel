"""Cloaking: comparing the bodies the browser received with the fetcher's."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession
from typer.testing import CliRunner

from script_sentinel import authorization, cloaking, explain, findings, scanner, sites
from script_sentinel.app import create_app
from script_sentinel.cli import app as cli_app
from script_sentinel.config import Settings
from script_sentinel.db.models import (
    ApprovalScope,
    FindingKind,
    FindingStatus,
    RenderCheck,
    Scan,
    ScanTrigger,
    Severity,
)
from script_sentinel.fetch import PageFetcher, ScriptFetchResult
from script_sentinel.render import FakeRenderer, PlaywrightRenderer, RenderLimits
from tests.conftest import FixtureSite
from tests.test_render import browser, browser_path
from tests.test_scan_render import LOADER, SKIMMED_UI, T0, UI_V1, Support
from tests.test_scanner import clock_from


class Fetcher(PageFetcher):
    """A fetcher that can change what the CDN serves after each script download."""

    def __init__(self, after: dict[str, list[bytes | int]] | None = None) -> None:
        super().__init__()
        self.after = after or {}
        self.downloads: list[str] = []
        self.cdn: FixtureSite | None = None

    async def fetch_script(
        self, url: str, *, trusted_origins: Sequence[str] = ()
    ) -> ScriptFetchResult:
        result = await super().fetch_script(url, trusted_origins=trusted_origins)
        self.downloads.append(url)
        queued = self.after.get(url)
        if queued and self.cdn is not None:
            path = url.removeprefix(self.cdn.origin)
            nxt = queued.pop(0)
            if isinstance(nxt, int):
                self.cdn.set(path, b"error", nxt)
            else:
                self.cdn.set(path, nxt, content_type="text/javascript")
        return result


@pytest.fixture
def support(fixture_site: FixtureSite, cdn: FixtureSite) -> Support:
    return Support(fixture_site, cdn)


def _cloaked_renderer(support: Support, ui_body: str) -> FakeRenderer:
    """The support page's browser, receiving ``ui_body`` for the chat UI."""
    return FakeRenderer(
        {support.url: support.browser()},
        bodies={
            support.url: {
                support.site.url("/app.js"): "window.app = 1;",
                support.loader: LOADER,
                support.ui: ui_body,
            }
        },
    )


async def _scan(
    session: AsyncSession,
    renderer: FakeRenderer,
    fetcher: PageFetcher | None = None,
    start: datetime = T0,
) -> Scan:
    async with fetcher or PageFetcher() as f:
        scan = await scanner.scan_site(
            session, "shop", f, trigger=ScanTrigger.CLI, renderer=renderer, clock=clock_from(start)
        )
    await session.commit()
    detailed, _ = await scanner.get_scan(session, scan.id)
    return detailed


def _checks(scan: Scan) -> dict[str, RenderCheck | None]:
    return {f.url: f.render_check for f in scan.script_fetches}


async def test_matching_bodies_are_recorded_and_raise_nothing(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    scan = await _scan(session, _cloaked_renderer(support, UI_V1))
    assert set(_checks(scan).values()) == {RenderCheck.MATCH}
    ui = next(f for f in scan.script_fetches if f.url == support.ui)
    assert ui.rendered_sha384 == ui.version.sha384  # type: ignore[union-attr]
    assert ui.rendered_version_id is None
    assert scan.findings_new == 0


async def test_a_script_that_cloaks_raises_script_cloaked(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    fetcher = Fetcher()
    scan = await _scan(session, _cloaked_renderer(support, SKIMMED_UI), fetcher)
    # The fetcher downloaded the UI twice and got the clean body both times.
    assert fetcher.downloads.count(support.ui) == 2
    assert _checks(scan)[support.ui] is RenderCheck.DIFFERS
    fetch = next(f for f in scan.script_fetches if f.url == support.ui)
    assert fetch.rendered_version_id is not None
    assert fetch.rendered_version_id != fetch.version_id
    # It's the page's first scan (its baseline), and the cloaked body is still reported.
    (finding,) = await findings.scan_findings(session, scan.id)
    assert finding.kind == FindingKind.SCRIPT_CLOAKED
    assert finding.severity is Severity.CRITICAL
    assert finding.locator == support.ui
    assert finding.version_id == fetch.rendered_version_id
    assert finding.previous_version_id == fetch.version_id
    assert finding.title == f"Script served the browser a different body: {support.ui}"
    detail = finding.detail
    assert detail["url"] == support.ui
    assert detail["reasons"][0].startswith("the browser received a different body")
    assert "collect.skim.test" in detail["hosts_added"]
    assert detail["payment_page"] is True
    assert detail["cosmetic"] is False
    assert detail["hunks"]
    # The browser's body is a body the script serves: it's in its current versions, and
    # the script is pending until someone approves it.
    scripts = {s.locator: s for s in await scanner.list_scripts(session, "shop")}
    assert str(fetch.rendered_version_id) in scripts[support.ui].current_version_ids
    # The built-in explainer says what happened.
    text = explain.BuiltinExplainer().explain_now(explain.facts_of(finding))
    assert "different code than a direct download" in text.summary


async def test_a_cloaked_body_is_reported_once_while_its_finding_is_open(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    renderer = _cloaked_renderer(support, SKIMMED_UI)
    first = await _scan(session, renderer)
    (finding,) = await findings.scan_findings(session, first.id)
    # Still cloaking: recorded on the fetch, but no second finding, and no script.changed.
    again = await _scan(session, renderer, start=T0.replace(hour=10))
    assert _checks(again)[support.ui] is RenderCheck.DIFFERS
    assert again.findings_new == 0
    await findings.set_status(
        session, finding.id, FindingStatus.ACKNOWLEDGED, actor="alice@example.com"
    )
    await session.commit()
    assert (await _scan(session, renderer, start=T0.replace(hour=11))).findings_new == 0
    # Resolved, and it comes back: reported again.
    await findings.set_status(
        session,
        finding.id,
        FindingStatus.RESOLVED,
        actor="alice@example.com",
        note="vendor rotated keys",
    )
    await session.commit()
    back = await _scan(session, renderer, start=T0.replace(hour=12))
    (reraised,) = await findings.scan_findings(session, back.id)
    assert reraised.kind == FindingKind.SCRIPT_CLOAKED
    # Approving the script pins the bodies it serves, the browser's included: accepted.
    scripts = {s.locator: s for s in await scanner.list_scripts(session, "shop")}
    await authorization.approve_script(
        session,
        "shop",
        scripts[support.ui].id,
        actor="alice@example.com",
        justification="the vendor serves browsers a different build",
        scope=ApprovalScope.PINNED,
    )
    await findings.set_status(
        session, reraised.id, FindingStatus.RESOLVED, actor="alice@example.com", note="approved"
    )
    await session.commit()
    assert (await _scan(session, renderer, start=T0.replace(hour=13))).findings_new == 0


async def test_cloaking_and_a_real_change_in_one_scan(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    await _scan(session, _cloaked_renderer(support, UI_V1))
    # The vendor ships v2 to everyone, and the browser gets a skimmed v2.
    v2 = UI_V1.replace("return 1", "return 2")
    support.cdn.set("/chat/ui.js", v2, content_type="text/javascript")
    scan = await _scan(
        session,
        _cloaked_renderer(support, SKIMMED_UI.replace("return 1", "return 2")),
        start=T0.replace(hour=10),
    )
    raised = {f.kind: f for f in await findings.scan_findings(session, scan.id)}
    assert set(raised) == {FindingKind.SCRIPT_CHANGED, FindingKind.SCRIPT_CLOAKED}
    # The change is measured on what the fetcher got; the cloaked body from there.
    assert raised[FindingKind.SCRIPT_CHANGED].detail["hosts_added"] == []
    assert raised[FindingKind.SCRIPT_CLOAKED].previous_version_id == (
        raised[FindingKind.SCRIPT_CHANGED].version_id
    )


async def test_a_body_that_changes_on_every_request_is_volatile(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    fetcher = Fetcher({support.ui: [b"window.chat = {t: 2};"]})
    fetcher.cdn = support.cdn
    scan = await _scan(session, _cloaked_renderer(support, "window.chat = {t: 3};"), fetcher)
    assert _checks(scan)[support.ui] is RenderCheck.VOLATILE
    fetch = next(f for f in scan.script_fetches if f.url == support.ui)
    assert fetch.rendered_version_id is None
    assert scan.findings_new == 0


async def test_a_failed_second_download_leaves_it_unchecked(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    fetcher = Fetcher({support.ui: [500]})
    fetcher.cdn = support.cdn
    scan = await _scan(session, _cloaked_renderer(support, SKIMMED_UI), fetcher)
    assert _checks(scan)[support.ui] is RenderCheck.UNCHECKED
    assert scan.findings_new == 0


async def test_a_script_the_fetcher_couldnt_download_is_unchecked(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session)
    support.cdn.set("/chat/ui.js", "blocked", 403)
    scan = await _scan(session, _cloaked_renderer(support, UI_V1))
    assert _checks(scan)[support.ui] is RenderCheck.UNCHECKED
    fetch = next(f for f in scan.script_fetches if f.url == support.ui)
    assert fetch.rendered_sha384 is not None
    assert fetch.version_id is None


async def test_only_whitespace_differs(session: AsyncSession, support: Support) -> None:
    await support.add_site(session)
    scan = await _scan(session, _cloaked_renderer(support, "/* build 2 */\n" + UI_V1))
    (finding,) = await findings.scan_findings(session, scan.id)
    assert finding.kind == FindingKind.SCRIPT_CLOAKED
    assert finding.detail["cosmetic"] is True
    assert finding.severity is Severity.MEDIUM  # low, raised for the payment page
    text = explain.BuiltinExplainer().explain_now(explain.facts_of(finding))
    assert "Only comments or whitespace differ" in text.summary
    assert "approving the browser's body" in text.recommendation


async def test_sites_that_dont_render_compare_nothing(
    session: AsyncSession, support: Support
) -> None:
    await support.add_site(session, render=False)
    fetcher = Fetcher()
    scan = await _scan(session, _cloaked_renderer(support, SKIMMED_UI), fetcher)
    assert set(_checks(scan).values()) == {None}
    assert len(fetcher.downloads) == len(set(fetcher.downloads))


async def test_bodies_for_urls_the_scan_didnt_fetch_are_ignored() -> None:
    renderer = FakeRenderer(bodies={"https://shop.test/": {"https://cdn.test/x.js": "1;"}})
    rendered = await renderer.render("https://shop.test/", [])
    result = scanner.PageResult(
        page_id=uuid.uuid4(),
        url="https://shop.test/",
        payment_page=False,
        fetch=None,  # type: ignore[arg-type]
        inventory=None,
        fetched_at=T0,
        render=rendered,
    )
    assert list(cloaking.rendered_bodies([result])) == ["https://cdn.test/x.js"]
    async with PageFetcher() as fetcher:
        assert await cloaking.check_bodies([result], {}, fetcher) == {}


# The CLI and the API


def test_cli_and_api_show_the_comparison(
    database_url: str, support: Support, monkeypatch: pytest.MonkeyPatch
) -> None:
    renderer = _cloaked_renderer(support, SKIMMED_UI)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", database_url)
    monkeypatch.setattr(Settings, "make_renderer", lambda self: renderer)
    runner = CliRunner()

    def invoke(*args: str) -> tuple[int, str]:
        result = runner.invoke(cli_app, list(args))
        return result.exit_code, result.output

    assert invoke("sites", "add", "shop", "--origin", support.site.origin, "--render")[0] == 0
    assert invoke("pages", "add", "shop", support.url, "--payment")[0] == 0
    code, out = invoke("scan", "run", "shop")
    assert code == 0, out
    assert "browser vs fetcher: 2 match, 1 differs" in out
    assert "warning: 1 scripts served the rendering browser a different body" in out
    assert f"  Script served the browser a different body: {support.ui}\n" in out
    assert "  CRITICAL " in out
    # The browser's body is a new version, but not a change of the script.
    assert "6 new versions, 0 scripts changed" in out
    code, out = invoke("scan", "run", "shop", "--json")
    payload = json.loads(out)
    ui = next(f for f in payload["script_fetches"] if f["url"] == support.ui)
    assert ui["render_check"] == "differs"
    assert ui["rendered_version_id"] is not None
    code, out = invoke("findings", "list", "shop", "--json")
    (finding,) = json.loads(out)
    code, out = invoke("findings", "show", finding["id"])
    assert f"  {support.ui}: a direct download got sha384 " in out
    assert "collect.skim.test" in out

    app = create_app(Settings(database_url=database_url), renderer=renderer)
    with TestClient(app) as client:
        scan = client.post("/v1/sites/shop/scans").json()
        ui = next(f for f in scan["script_fetches"] if f["url"] == support.ui)
        assert ui["render_check"] == "differs"
        assert ui["rendered_sha384"]
        assert ui["rendered_version_id"]


# The real browser


@browser
async def test_chromium_catches_a_script_that_cloaks_by_user_agent(
    session: AsyncSession, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    """The CDN serves its payload to browsers only: the fetcher alone can't see it."""
    cdn.cloak("/widget.js", clean=UI_V1, for_browsers=SKIMMED_UI)
    fixture_site.page(
        "/checkout",
        f"""<html><head><script>
        var s = document.createElement("script"); s.src = "{cdn.url("/widget.js")}";
        document.head.appendChild(s);
        </script></head><body></body></html>""",
    )
    await sites.create_site(
        session,
        name="shop",
        allowed_origins=[fixture_site.origin],
        scan_interval_hours=24,
        render_pages=True,
    )
    await sites.add_page(session, "shop", url=fixture_site.url("/checkout"), payment_page=True)
    await session.commit()
    renderer = PlaywrightRenderer(
        RenderLimits(timeout_seconds=10, settle_seconds=1, browser_path=browser_path())
    )
    try:
        async with PageFetcher() as fetcher:
            scan = await scanner.scan_site(
                session, "shop", fetcher, trigger=ScanTrigger.CLI, renderer=renderer
            )
        await session.commit()
    finally:
        await renderer.aclose()
    detailed, _ = await scanner.get_scan(session, scan.id)
    assert _checks(detailed) == {cdn.url("/widget.js"): RenderCheck.DIFFERS}
    (finding,) = await findings.scan_findings(session, scan.id)
    assert finding.kind == FindingKind.SCRIPT_CLOAKED
    assert finding.severity is Severity.CRITICAL
    assert "collect.skim.test" in finding.detail["hosts_added"]
    agents = [agent for path, agent in cdn.requests if path == "/widget.js"]
    assert sum("Mozilla/" in a for a in agents) == 1  # the browser
    assert sum("script-sentinel" in a for a in agents) == 2  # the fetcher, twice


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ({"hosts_added": ["x.test"]}, "Only the browser's code references x.test."),
        ({}, "The rules found no extra destinations or skimmer behaviour in it."),
    ],
)
def test_the_explainer_says_what_only_the_browser_got(
    extra: dict[str, object], expected: str
) -> None:
    facts = {
        "kind": "script.cloaked",
        "severity": "medium",
        "script": "https://cdn.test/a.js",
        "pages": ["https://shop.test/"],
        **extra,
    }
    text = explain.BuiltinExplainer().explain_now(facts)
    assert text.summary.endswith(expected)
    assert text.summary.startswith("https://cdn.test/a.js served the browser rendering 1 page")
