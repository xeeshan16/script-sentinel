"""Rendering: merging what the browser saw, the fake, settings, and the real renderer."""

from __future__ import annotations

import builtins
import glob
import gzip
import os
import socket
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpcore
import httpx
import pytest

from script_sentinel import render
from script_sentinel.config import Settings
from script_sentinel.db.models import RenderStatus, ScriptDiscovery, ScriptType
from script_sentinel.inventory import PageInventory, parse_scripts
from script_sentinel.netguard import AddressGuard, BlockedAddressError, parse_networks
from script_sentinel.render import (
    FakeRenderer,
    PlaywrightRenderer,
    RenderedScript,
    RenderLimits,
    RenderResult,
    combine,
    merge_rendered,
)
from tests.conftest import FixtureSite
from tests.test_examples import serve

PAGE = "https://shop.test/checkout"
CANT_FETCH = "rendered page loaded a script from a URL that can't be fetched: "
HTML = """<html><head>
<script src="/js/app.js"></script>
<script>window.cfg = {a: 1};\r\nwindow.cfg.b = 2;</script>
<script>track()</script>
<script>track()</script>
</head></html>"""


def _ok(*scripts: RenderedScript) -> RenderResult:
    return RenderResult(PAGE, RenderStatus.OK, final_url=PAGE, scripts=list(scripts))


def _inventory() -> PageInventory:
    return parse_scripts(HTML, PAGE)


# Merging


def test_scripts_in_the_html_are_not_added_again() -> None:
    inventory = _inventory()
    stats = merge_rendered(
        inventory,
        _ok(
            RenderedScript("https://shop.test/js/app.js#x"),
            # The browser normalizes CRLF; the static parser kept it.
            RenderedScript(None, body="window.cfg = {a: 1};\nwindow.cfg.b = 2;"),
            RenderedScript(None, body="track()"),
            RenderedScript(None, body="track()"),
        ),
    )
    assert stats == render.MergeStats(0, 0)
    assert len(inventory.scripts) == 4
    assert all(p.discovery is ScriptDiscovery.STATIC for p in inventory.scripts)


def test_injected_and_imported_scripts_are_appended_with_their_origin() -> None:
    inventory = _inventory()
    stats = merge_rendered(
        inventory,
        _ok(
            RenderedScript(None, body="track()"),
            RenderedScript(None, body="track()"),
            RenderedScript(None, body="track()"),  # a third copy was injected
            RenderedScript(
                "https://cdn.test/chat.js",
                is_async=True,
                integrity=" sha384-abc ",
                crossorigin="anonymous",
                nonce="n1",
                initiator="https://shop.test/js/app.js",
            ),
            RenderedScript(
                "https://cdn.test/hours.mjs",
                type_attribute="module",
                element=False,
                initiator="https://cdn.test/chat.js",
            ),
            RenderedScript("https://cdn.test/chat.js"),  # the same URL again
        ),
    )
    assert stats == render.MergeStats(3, 0)
    static, added = inventory.scripts[:4], inventory.scripts[4:]
    assert [p.position for p in added] == [5, 6, 7]
    inline, chat, hours = added
    assert inline.body == "track()"
    assert inline.inline_index == 4  # after the page's three inline blocks
    assert inline.discovery is ScriptDiscovery.INJECTED
    assert chat.src == "https://cdn.test/chat.js"
    assert chat.inline_index is None
    assert chat.integrity == "sha384-abc"
    assert chat.nonce_digest is not None
    assert chat.is_async
    assert chat.initiator == "https://shop.test/js/app.js"
    assert hours.discovery is ScriptDiscovery.IMPORTED
    assert hours.script_type is ScriptType.MODULE
    assert hours.initiator == "https://cdn.test/chat.js"
    assert len(static) == 4
    assert inventory.warnings == []


def test_detached_scripts_are_flagged_and_warned_about() -> None:
    inventory = _inventory()
    stats = merge_rendered(
        inventory,
        _ok(
            RenderedScript("https://skim.test/s.js", connected=False),
            RenderedScript(None, body="steal()", connected=False),
            # Requests with no element are never "detached".
            RenderedScript("https://cdn.test/m.mjs", element=False, connected=False),
        ),
    )
    assert stats == render.MergeStats(3, 2)
    assert [p.detached for p in inventory.scripts[4:]] == [True, True, False]
    assert inventory.warnings == [
        "a script removed its element after loading: https://skim.test/s.js",
        "a script removed its element after loading: inline script",
    ]


def test_what_cant_be_inventoried_is_skipped_or_warned_about() -> None:
    inventory = parse_scripts("<p>no scripts</p>", PAGE)
    stats = merge_rendered(
        inventory,
        _ok(
            RenderedScript(None, body='{"a": 1}', type_attribute="application/json"),
            RenderedScript(None, body="   "),
            RenderedScript(None, body=None),
            RenderedScript("blob:https://shop.test/1234"),
            RenderedScript("data:text/javascript;base64,%%%"),
            RenderedScript("/relative.js"),
            RenderedScript("https://cdn.test/" + "a" * 3000),
            RenderedScript("http://[::1"),
            RenderedScript("data:text/javascript,go()", initiator="javascript:void(0)"),
            RenderedScript(None, body="x" * 50, initiator="https://shop.test/" + "b" * 3000),
        ),
        max_inline_bytes=20,
    )
    assert stats.added == 1
    (decoded,) = inventory.scripts
    assert decoded.body == "go()"
    assert decoded.src is None
    assert decoded.initiator is None  # not an http(s) URL
    assert inventory.warnings == [
        f"{CANT_FETCH}blob:https://shop.test/1234",
        "rendered page: skipped an invalid data: URL",
        f"{CANT_FETCH}/relative.js",
        f"{CANT_FETCH}https://cdn.test/" + "a" * 63,
        f"{CANT_FETCH}http://[::1",
        "rendered page: skipped an injected inline script over 20 bytes",
    ]


def test_requests_the_guard_refused_become_a_warning() -> None:
    inventory = parse_scripts("<p>no scripts</p>", PAGE)
    result = _ok()
    result.refused_requests = 7
    result.refused = [f"http://10.0.0.{i}/x.js" for i in range(5)]
    merge_rendered(inventory, result)
    assert inventory.warnings == [
        "the address guard refused 7 request(s) the rendered page made to non-public "
        "addresses: http://10.0.0.0/x.js, http://10.0.0.1/x.js, http://10.0.0.2/x.js and 2 more"
    ]
    inventory = parse_scripts("", PAGE)
    result.refused_requests, result.refused = 1, ["http://169.254.169.254/latest"]
    merge_rendered(inventory, result)
    assert inventory.warnings == [
        "the address guard refused 1 request(s) the rendered page made to non-public "
        "addresses: http://169.254.169.254/latest"
    ]


@pytest.mark.parametrize(
    ("url", "off_site"),
    [
        ("https://shop.test/js/app.js", False),
        ("wss://shop.test/live", False),
        ("ws://shop.test/live", True),  # the site is https only
        ("https://cdn.test/x.js", True),
        ("wss://cdn.test/live", True),
        ("http://[::1", True),  # unparseable
    ],
)
def test_what_counts_as_off_site(url: str, off_site: bool) -> None:
    assert render._off_site(url, ["https://shop.test"]) is off_site


def test_refusals_are_recognised_through_httpxs_wrapping() -> None:
    def wrapped() -> httpx.ConnectError:
        try:
            try:
                raise BlockedAddressError("refused to connect to x: 10.0.0.1")
            except httpcore.ConnectError as exc:
                raise httpx.ConnectError(str(exc)) from exc
        except httpx.ConnectError as outer:
            return outer
        raise AssertionError  # pragma: no cover

    assert render._blocked(wrapped())
    assert not render._blocked(httpx.ConnectError("connection refused"))


def test_merging_stops_at_the_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(render, "MAX_RENDERED_SCRIPTS", 2)
    inventory = parse_scripts("", PAGE)
    stats = merge_rendered(
        inventory, _ok(*(RenderedScript(f"https://cdn.test/{i}.js") for i in range(5)))
    )
    assert stats.added == 2
    assert inventory.warnings == ["rendering found more than 2 scripts; the rest were skipped"]


# Combining the recorder's elements with the network's script requests


def test_combine_matches_requests_to_elements() -> None:
    elements: list[dict[str, Any]] = [
        {"src": "https://cdn.test/loader.js", "is_async": True, "connected": True},
        {"src": None, "body": "cfg()", "connected": False},
        {"src": "https://cdn.test/ui.js#frag", "nonce": "", "connected": True},
    ]
    requests = [
        ("https://cdn.test/loader.js", "https://shop.test/"),
        ("https://cdn.test/ui.js", "https://cdn.test/loader.js"),
        ("https://cdn.test/ui.js", "ignored: the first initiator wins"),
        ("https://shop.test/a.mjs", "https://shop.test/main.mjs"),
    ]
    loader, inline, ui, module = combine(elements, requests)
    assert loader == RenderedScript(
        "https://cdn.test/loader.js", is_async=True, initiator="https://shop.test/"
    )
    assert inline == RenderedScript(None, body="cfg()", connected=False)
    assert ui.initiator == "https://cdn.test/loader.js"
    assert ui.nonce is None
    assert module == RenderedScript(
        "https://shop.test/a.mjs",
        type_attribute="module",
        element=False,
        initiator="https://shop.test/main.mjs",
    )


def test_initiators_come_from_the_stack_or_the_url() -> None:
    assert render._initiator({"initiator": {"type": "parser", "url": "x"}}) is None
    stack = {"callFrames": [{"url": ""}, {"url": "https://cdn.test/a.js"}]}
    assert render._initiator({"initiator": {"type": "script", "stack": stack}}) == (
        "https://cdn.test/a.js"
    )
    assert render._initiator({"initiator": {"type": "script", "url": "https://x.test/"}}) == (
        "https://x.test/"
    )
    assert render._initiator({"initiator": {"type": "other"}}) is None
    assert render._initiator({}) is None


# The fake and the settings


async def test_fake_renderer() -> None:
    fake = FakeRenderer(
        {
            PAGE: [RenderedScript("https://cdn.test/a.js")],
            "https://shop.test/broken": RuntimeError("net::ERR_CONNECTION_REFUSED\nmore"),
            "https://shop.test/blank": RuntimeError(""),
        }
    )
    ok = await fake.render(PAGE, ["https://shop.test"])
    assert ok.status is RenderStatus.OK
    assert [s.src for s in ok.scripts] == ["https://cdn.test/a.js"]
    failed = await fake.render("https://shop.test/broken", [])
    assert failed.status is RenderStatus.FAILED
    assert failed.error == "RuntimeError: net::ERR_CONNECTION_REFUSED"
    assert (await fake.render("https://shop.test/blank", [])).error == "RuntimeError"
    nothing = await fake.render("https://shop.test/other", [])
    assert nothing.status is RenderStatus.OK
    assert nothing.scripts == []
    assert fake.calls[0] == (PAGE, ("https://shop.test",))
    await fake.aclose()
    assert fake.closed


async def test_fake_renderer_hands_back_canned_bodies() -> None:
    fake = FakeRenderer(
        {PAGE: [RenderedScript("https://cdn.test/a.js")]},
        bodies={PAGE: {"https://cdn.test/a.js": "window.a = 1;", "https://cdn.test/b.js": b"b"}},
    )
    result = await fake.render(PAGE, [])
    assert result.bodies["https://cdn.test/a.js"].body == b"window.a = 1;"
    assert result.bodies["https://cdn.test/b.js"].content_type == "text/javascript"
    assert result.bodies_skipped == 0
    assert (await fake.render("https://shop.test/other", [])).bodies == {}


def test_unavailable_result() -> None:
    result = render.unavailable(PAGE)
    assert result.status is RenderStatus.UNAVAILABLE
    assert result.error is not None
    assert "SENTINEL_RENDERER" in result.error


def test_settings_build_the_renderer() -> None:
    assert Settings(renderer="off").make_renderer() is None
    built = Settings(
        renderer="playwright",
        render_timeout_seconds=5,
        render_settle_seconds=0.5,
        render_concurrency=3,
        render_browser_path="/opt/chrome",
        render_user_agent="UA/1",
    ).make_renderer()
    assert isinstance(built, PlaywrightRenderer)
    assert built.limits == RenderLimits(5, 0.5, 3, "/opt/chrome", "UA/1")
    assert built.address_guard is None
    guarded = Settings(
        renderer="playwright",
        block_private_addresses=True,
        private_address_allowlist="10.0.0.0/8",
        max_script_bytes=4096,
        max_redirects=2,
    ).make_renderer()
    assert isinstance(guarded, PlaywrightRenderer)
    assert guarded.address_guard == AddressGuard(allowed=parse_networks(["10.0.0.0/8"]))
    assert (guarded.limits.max_response_bytes, guarded.limits.max_redirects) == (4096, 2)


async def test_a_missing_playwright_package_is_a_failed_render(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def no_playwright(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("playwright"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_playwright)
    ticks = iter([1.0, 1.25])
    renderer = PlaywrightRenderer(clock=lambda: next(ticks))
    result = await renderer.render(PAGE, ["https://shop.test"])
    assert result.status is RenderStatus.FAILED
    assert result.error is not None
    assert result.error.startswith("RendererUnavailableError: Playwright isn't installed")
    assert result.elapsed_ms == 250
    await renderer.aclose()  # nothing was started


# The real browser (opt in: SENTINEL_TEST_BROWSER=1, CI installs Chromium)

browser = pytest.mark.skipif(
    not os.environ.get("SENTINEL_TEST_BROWSER"),
    reason="set SENTINEL_TEST_BROWSER=1 to run the headless browser tests",
)


def browser_path() -> str | None:
    """SENTINEL_TEST_BROWSER_PATH, a glob, picks a Chromium other than Playwright's own."""
    pattern = os.environ.get("SENTINEL_TEST_BROWSER_PATH")
    if not pattern:
        return None
    found = sorted(glob.glob(pattern))
    return found[0] if found else pattern


@pytest.fixture
async def chromium() -> AsyncIterator[PlaywrightRenderer]:
    renderer = PlaywrightRenderer(
        RenderLimits(timeout_seconds=10, settle_seconds=1, browser_path=browser_path())
    )
    try:
        yield renderer
    finally:
        await renderer.aclose()


@pytest.fixture
def demo() -> Iterator[serve.Demo]:  # type: ignore[name-defined]
    with serve.start() as running:
        yield running


@browser
async def test_chromium_finds_what_the_support_page_loads_at_runtime(
    chromium: PlaywrightRenderer,
    demo: serve.Demo,  # type: ignore[name-defined]
) -> None:
    url = f"{demo.site_origin}/support.html"
    result = await chromium.render(url, [demo.site_origin])
    assert result.status is RenderStatus.OK, result.error
    assert result.final_url == url
    inventory = parse_scripts(
        (serve.SITE_DIR / "support.html").read_text().replace("{{CDN}}", demo.cdn_origin), url
    )
    stats = merge_rendered(inventory, result)
    assert stats == render.MergeStats(4, 0)
    added = {(p.src or p.body, p.discovery, p.initiator) for p in inventory.scripts[3:]}
    cdn = f"{demo.cdn_origin}/widgets/v1"
    assert added == {
        (f"{cdn}/loader.js", ScriptDiscovery.INJECTED, url),
        (f"{cdn}/chat-ui.js", ScriptDiscovery.INJECTED, f"{cdn}/loader.js"),
        (
            "window.exampleChat = {position: 'bottom-right', greeting: 'Hi!'};",
            ScriptDiscovery.INJECTED,
            None,
        ),
        (
            f"{demo.site_origin}/js/hours.mjs",
            ScriptDiscovery.IMPORTED,
            f"{demo.site_origin}/js/support.mjs",
        ),
    }


@browser
async def test_chromium_sees_scripts_that_remove_themselves(
    chromium: PlaywrightRenderer, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.set("/s.js", "window.ran = 1;", content_type="text/javascript")
    fixture_site.page(
        "/p",
        f"""<html><head><script>
        var s = document.createElement("script");
        s.src = "{cdn.url("/s.js")}";
        s.onload = function () {{ s.remove(); }};
        document.head.appendChild(s);
        var late = document.createElement("script");
        document.head.appendChild(late);
        late.text = "window.late = 1;";
        </script></head><body><img src="/pixel.gif"></body></html>""",
    )
    result = await chromium.render(fixture_site.url("/p"), [fixture_site.origin])
    assert result.status is RenderStatus.OK, result.error
    injected = {s.src or s.body: s for s in result.scripts if s.initiator}
    assert injected[cdn.url("/s.js")].connected is False
    assert any(s.body == "window.late = 1;" for s in result.scripts)
    assert result.blocked_requests == 1
    assert "/pixel.gif" not in fixture_site.paths()


@browser
async def test_chromium_keeps_the_bodies_the_page_received(
    chromium: PlaywrightRenderer, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.set("/a.js", "window.a = 1;", content_type="text/javascript; charset=utf-8")
    cdn.set("/r", b"", 302, location=cdn.url("/final.js"))
    cdn.set(
        "/final.js",
        gzip.compress(b"window.final = 1;"),
        content_type="text/javascript",
        content_encoding="gzip",
    )
    cdn.set("/gone.js", "nope", 404, content_type="text/javascript")
    cdn.page("/frame", f'<script src="{cdn.url("/in-frame.js")}"></script>')
    cdn.set("/in-frame.js", "window.f = 1;", content_type="text/javascript")
    fixture_site.page(
        "/p",
        f"""<html><head><script src="{cdn.url("/a.js")}#x"></script>
        <script src="{cdn.url("/gone.js")}"></script>
        <script>
        var s = document.createElement("script");
        s.src = "{cdn.url("/r")}";
        document.head.appendChild(s);
        </script></head><body><iframe src="{cdn.url("/frame")}"></iframe></body></html>""",
    )
    result = await chromium.render(fixture_site.url("/p"), [fixture_site.origin])
    assert result.status is RenderStatus.OK, result.error
    # Keyed by the URL the page asked for: no fragment, and a redirect's first URL. The
    # body is decoded. A 404 and the iframe's script (another document) aren't kept.
    assert {url: b.body for url, b in result.bodies.items()} == {
        cdn.url("/a.js"): b"window.a = 1;",
        cdn.url("/r"): b"window.final = 1;",
    }
    assert result.bodies[cdn.url("/a.js")].content_type == "text/javascript; charset=utf-8"
    assert result.bodies_skipped == 0


@browser
async def test_chromium_skips_bodies_over_the_limits(
    fixture_site: FixtureSite, cdn: FixtureSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    cdn.set("/small.js", "window.s = 1;", content_type="text/javascript")
    cdn.set("/big.js", "window.b = '" + "x" * 100 + "';", content_type="text/javascript")
    cdn.set("/other.js", "window.o = 2;", content_type="text/javascript")
    fixture_site.page(
        "/p",
        f"""<html><head><script src="{cdn.url("/small.js")}"></script>
        <script src="{cdn.url("/big.js")}"></script></head></html>""",
    )
    fixture_site.page(
        "/q",
        f"""<html><head><script src="{cdn.url("/small.js")}"></script>
        <script src="{cdn.url("/other.js")}"></script></head></html>""",
    )
    renderer = PlaywrightRenderer(
        RenderLimits(
            timeout_seconds=10, settle_seconds=1, browser_path=browser_path(), max_response_bytes=50
        )
    )
    try:
        # One body is over the per-body limit (its content-length says so).
        result = await renderer.render(fixture_site.url("/p"), [fixture_site.origin])
        assert result.status is RenderStatus.OK, result.error
        assert list(result.bodies) == [cdn.url("/small.js")]
        assert result.bodies_skipped == 1
        # Two fit the per-body limit, but only one fits the page's budget.
        monkeypatch.setattr(render, "MAX_RENDERED_BODY_BYTES", 20)
        result = await renderer.render(fixture_site.url("/q"), [fixture_site.origin])
        assert result.status is RenderStatus.OK, result.error
        assert len(result.bodies) == 1
        assert result.bodies_skipped == 1
    finally:
        await renderer.aclose()


@browser
async def test_chromium_stays_on_the_allowlist(
    chromium: PlaywrightRenderer, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.page("/elsewhere", "<p>elsewhere</p>")
    fixture_site.set("/redirect", b"", 302, location=cdn.url("/elsewhere"))
    result = await chromium.render(fixture_site.url("/redirect"), [fixture_site.origin])
    assert result.status is RenderStatus.FAILED
    assert result.error == f"the page navigated off the allowlist to {cdn.url('/elsewhere')}"
    # A script navigating away is stopped; the page stays where it was.
    fixture_site.page(
        "/leave", f'<script>location.href = "{cdn.url("/elsewhere")}";</script><p>here</p>'
    )
    result = await chromium.render(fixture_site.url("/leave"), [fixture_site.origin])
    assert result.status is RenderStatus.OK, result.error
    assert result.final_url == fixture_site.url("/leave")
    assert cdn.paths() == ["/elsewhere"]  # only the redirect's own hop


@browser
async def test_chromium_failures_are_results_and_the_browser_comes_back(
    chromium: PlaywrightRenderer, fixture_site: FixtureSite
) -> None:
    fixture_site.page("/ok", "<script>1</script>")
    with socket.socket() as sock:  # a port nothing listens on once it's closed
        sock.bind(("127.0.0.1", 0))
        closed = f"http://127.0.0.1:{sock.getsockname()[1]}"
    failed = await chromium.render(closed + "/", [closed])
    assert failed.status is RenderStatus.FAILED
    assert failed.error is not None
    assert "ERR_CONNECTION_REFUSED" in failed.error
    # The browser goes away (a crash, say): the next render launches another one.
    assert chromium._browser is not None
    await chromium._browser.close()
    result = await chromium.render(fixture_site.url("/ok"), [fixture_site.origin])
    assert result.status is RenderStatus.OK, result.error
    assert [s.body for s in result.scripts] == ["1"]


# The renderer with the address guard on


@pytest.fixture
def guarded_page(fixture_site: FixtureSite, cdn: FixtureSite) -> str:
    """A page that reaches the CDN every way a page can: a script (which loads another
    through a redirect, gzipped), fetch(), an iframe, a worker's fetch() and a WebSocket."""
    cdn.set(
        "/s.js",
        f'var t = document.createElement("script"); t.src = "{cdn.url("/r")}";'
        "document.head.appendChild(t);",
        content_type="text/javascript",
    )
    cdn.set("/r", b"", 302, location=cdn.url("/z.js"))
    cdn.set(
        "/z.js",
        gzip.compress(
            b'var u = document.createElement("script"); u.text = "window.z = 1";'
            b"document.head.appendChild(u);"
        ),
        content_type="text/javascript",
        content_encoding="gzip",
    )
    cdn.set("/api", "{}", content_type="application/json")
    cdn.page("/frame", "<p>frame</p>")
    fixture_site.set(
        "/w.js", f'fetch("{cdn.url("/from-worker")}");', content_type="text/javascript"
    )
    fixture_site.page(
        "/",
        f"""<html><head><script src="{cdn.url("/s.js")}"></script>
        <script>
        fetch("{cdn.url("/api")}").catch(function () {{}});
        new Worker("/w.js");
        new WebSocket("ws://{cdn.origin.removeprefix("http://")}/ws");
        </script></head><body><iframe src="{cdn.url("/frame")}"></iframe></body></html>""",
    )
    return fixture_site.url("/")


def _guarded(guard: AddressGuard, **limits: Any) -> PlaywrightRenderer:
    return PlaywrightRenderer(
        RenderLimits(timeout_seconds=10, settle_seconds=1, browser_path=browser_path(), **limits),
        address_guard=guard,
    )


@browser
async def test_with_the_guard_the_browser_never_reaches_a_private_address(
    guarded_page: str, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    renderer = _guarded(AddressGuard())
    try:
        result = await renderer.render(guarded_page, [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert result.status is RenderStatus.OK, result.error
    assert cdn.paths() == []  # nothing reached it, from the page, the iframe or the worker
    assert sorted(result.refused) == sorted(
        cdn.url(p) for p in ("/s.js", "/api", "/frame", "/from-worker")
    )
    assert (result.guarded_requests, result.refused_requests) == (4, 4)
    assert result.websockets_closed == 1
    # The site's own origin isn't guarded, like the pages on it.
    assert "/w.js" in fixture_site.paths()
    # The refused script is still in the inventory (the scanner's download refuses it too).
    assert cdn.url("/s.js") in {s.src for s in result.scripts}
    inventory = parse_scripts("", guarded_page)
    merge_rendered(inventory, result)
    assert inventory.warnings[0].startswith("the address guard refused 4 request(s)")


@browser
async def test_with_the_guard_off_site_requests_are_made_through_it(
    guarded_page: str, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    renderer = _guarded(AddressGuard(allowed=parse_networks(["127.0.0.0/8"])))
    try:
        result = await renderer.render(guarded_page, [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert result.status is RenderStatus.OK, result.error
    assert sorted(cdn.paths()) == ["/api", "/frame", "/from-worker", "/r", "/s.js", "/z.js"]
    assert (result.guarded_requests, result.refused_requests) == (6, 0)
    assert result.websockets_closed == 1  # WebSockets can't go through the guard
    # The redirect was followed and the gzipped body decoded: the script it led to ran.
    # The renderer followed it, so the browser saw /z.js's body as /r's.
    seen = {s.src or s.body for s in result.scripts}
    assert {cdn.url("/s.js"), cdn.url("/r"), "window.z = 1"} <= seen
    assert cdn.url("/z.js") not in seen
    # The bodies the guard handed the browser are kept like any other, decoded.
    assert result.bodies[cdn.url("/r")].body.startswith(b"var u = document.createElement(")
    assert cdn.url("/s.js") in result.bodies


@browser
async def test_with_the_guard_redirects_cant_reach_a_private_address(
    fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    """Playwright doesn't route a redirect's next hop, so the renderer follows redirects:
    a first-party URL redirecting to a private address is refused, not fetched."""
    cdn.set("/secret", "window.secret = 1;", content_type="text/javascript")
    fixture_site.set("/go.js", b"", 302, location=cdn.url("/secret"))
    fixture_site.set("/away", b"", 302, location=cdn.url("/secret"))
    fixture_site.page(
        "/",
        '<script src="/go.js"></script>'
        '<script>setTimeout(function () { location.href = "/away"; }, 50);</script>',
    )
    renderer = _guarded(AddressGuard())
    try:
        result = await renderer.render(fixture_site.url("/"), [fixture_site.origin])
        assert result.status is RenderStatus.OK, result.error
        assert result.refused == [cdn.url("/secret")]
        # The script's navigation off the allowlist (by a redirect) left the page in place.
        assert "/away" in fixture_site.paths()
        assert result.final_url == fixture_site.url("/")
        # The page itself redirecting off the allowlist fails the render.
        failed = await renderer.render(fixture_site.url("/away"), [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert failed.status is RenderStatus.FAILED
    assert failed.error == f"the page navigated off the allowlist to {cdn.url('/secret')}"
    assert cdn.paths() == []


@browser
async def test_with_the_guard_cookies_stay_with_the_first_origin(
    fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.set("/land", "{}", content_type="application/json")
    fixture_site.set("/hop", b"", 302, location=cdn.url("/land"))
    fixture_site.page(
        "/", '<script>document.cookie = "sid=s3cret"; fetch("/hop").catch(function () {});</script>'
    )
    renderer = _guarded(AddressGuard(allowed=parse_networks(["127.0.0.0/8"])))
    try:
        result = await renderer.render(fixture_site.url("/"), [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert result.status is RenderStatus.OK, result.error
    assert fixture_site.headers["/hop"]["cookie"] == "sid=s3cret"
    assert cdn.paths() == ["/land"]
    assert "cookie" not in cdn.headers["/land"]


@browser
async def test_with_the_guard_the_browser_doesnt_resolve_off_site_names_itself(
    fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    """The guard resolves vendor.test (which DNS can't), so the browser never connected."""
    port = cdn.origin.rsplit(":", 1)[1]
    cdn.set(
        "/v.js",
        'var v = document.createElement("script"); v.text = "window.v = 1";'
        "document.head.appendChild(v);",
        content_type="text/javascript",
    )
    fixture_site.page("/", f'<script src="http://vendor.test:{port}/v.js"></script>')

    async def resolve(host: str, port: int) -> list[str]:
        assert host == "vendor.test"
        return ["127.0.0.1"]

    renderer = _guarded(AddressGuard(allowed=parse_networks(["127.0.0.0/8"]), resolver=resolve))
    try:
        result = await renderer.render(fixture_site.url("/"), [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert result.status is RenderStatus.OK, result.error
    assert "window.v = 1" in {s.body for s in result.scripts}
    assert cdn.paths() == ["/v.js"]


@browser
async def test_with_the_guard_oversized_or_endless_responses_are_dropped(
    fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.set(
        "/big.js",
        'var b = document.createElement("script"); b.text = "window.b = 1";'
        "document.head.appendChild(b);" + " " * 500,
        content_type="text/javascript",
    )
    cdn.set("/loop", b"", 302, location="/loop")
    cdn.set("/ftp", b"", 302, location="ftp://files.test/x.js")
    fixture_site.page(
        "/",
        f'<script src="{cdn.url("/big.js")}"></script><script src="{cdn.url("/loop")}"></script>'
        f'<script src="{cdn.url("/ftp")}"></script>',
    )
    renderer = _guarded(
        AddressGuard(allowed=parse_networks(["127.0.0.0/8"])),
        max_response_bytes=400,  # the page fits; big.js doesn't
        max_redirects=2,
    )
    try:
        result = await renderer.render(fixture_site.url("/"), [fixture_site.origin])
    finally:
        await renderer.aclose()
    assert result.status is RenderStatus.OK, result.error
    # One hop for the oversized body, three for the loop (two redirects allowed), one for
    # the redirect to ftp:. None is a refusal, and none reaches the browser.
    assert (result.guarded_requests, result.refused_requests) == (5, 0)
    assert cdn.paths().count("/loop") == 3
    assert "window.b = 1" not in {s.body for s in result.scripts}
