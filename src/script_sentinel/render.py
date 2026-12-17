"""Rendering pages in a headless browser to find the scripts they add at runtime.

Static parsing (:mod:`script_sentinel.inventory`) sees the ``<script>`` elements in the HTML
as served. Tag managers, consent banners, chat widgets and A/B tools load more scripts once
the page runs, and that is exactly where Magecart-style skimmers like to hide: a loader
injects the real payload, often removing its ``<script>`` element again afterwards. PCI DSS
6.4.3 asks for an inventory of *all* scripts that run on a payment page, so those count too.

A :class:`Renderer` loads a page and reports every script it saw:

* **injected** scripts: ``<script>`` elements other scripts added, recorded by a
  ``MutationObserver`` that runs in an isolated world (page scripts can neither see it nor
  tamper with it), with the attributes they had when they were inserted and whether they
  were still in the document at the end (``detached`` when they weren't);
* **imported** scripts: script requests with no element of their own (module imports,
  ``import()``), taken from the browser's network events;
* for both, the script that loaded it, when the browser's initiator information says;
* the **bodies** of the scripts the browser downloaded (main frame, 2xx answers), keyed by
  the URL the page asked for. The scanner hashes them and compares them with what its own
  fetcher got for the same URL (see :mod:`script_sentinel.cloaking`): a skimmer that
  serves clean code to scanners and its payload to browsers shows up as a difference.

:func:`merge_rendered` folds what the browser saw into the static inventory: anything
already in the HTML stays as it is, and the rest is appended with its discovery. The
scanner then fetches, hashes, versions and judges rendered scripts exactly like static ones.

Implementations:

* :class:`PlaywrightRenderer`: Chromium through Playwright (the optional ``render`` extra).
  One browser per process, launched on first use, and a fresh context per page so nothing
  (cookies, storage, cache) carries over between pages. Only the main frame counts: an
  iframe is another document with its own inventory. Images, media and fonts are never
  downloaded, service workers are blocked, and a script's navigation off the site's
  allowlist is answered with an empty 204 so the browser stays put. A page that redirects
  off the allowlist fails to render.

  With an :class:`~script_sentinel.netguard.AddressGuard` (``SENTINEL_BLOCK_PRIVATE_ADDRESSES``),
  the browser makes no HTTP connections of its own. Every request (the page, scripts,
  ``fetch()``, iframes, workers' requests) is intercepted and made by the renderer, which
  follows redirects itself and hands the final answer back to the browser. Hops on the
  site's own origins are exempt, as they are for the fetcher; every other hop goes through
  the guard, so a request or a redirect to a host that resolves to a private, loopback or
  link-local address is aborted and listed on the result. The redirects have to be
  followed here: Playwright doesn't route a redirect's next hop, so the browser would
  connect to it directly. Because the guard both checks and connects, a name that rebinds
  between the two can't slip through either. WebSockets to other origins are closed
  (counted on the result) whatever their address, since the guard can't carry them.
* :class:`FakeRenderer`: returns canned results; tests and the demo use it.

Rendering never fails a scan: a page that can't be rendered keeps its static inventory and
records why on its snapshot.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urldefrag, urljoin, urlsplit

import httpx

from script_sentinel.db.models import RenderStatus, ScriptDiscovery
from script_sentinel.inventory import PageInventory, ParsedScript, classify_type, decode_data_url
from script_sentinel.netguard import AddressGuard, BlockedAddressError
from script_sentinel.origins import MAX_URL_LENGTH, is_allowed, origin_of

if TYPE_CHECKING:  # pragma: no cover
    from playwright.async_api import (
        Browser,
        Playwright,
        Request,
        Response,
        Route,
        WebSocketRoute,
    )

# Resource types a render never downloads: nothing in them can add a script.
BLOCKED_RESOURCE_TYPES = frozenset({"image", "media", "font"})
# The isolated world the recorder runs in.
_WORLD = "script-sentinel"
# At most this many rendered scripts per page are kept; the rest become a warning.
MAX_RENDERED_SCRIPTS = 500
# At most this many refused URLs are listed on a result (all of them are counted).
MAX_REFUSED_LISTED = 20
# At most this many bytes of script bodies are kept per rendered page; the rest are counted.
MAX_RENDERED_BODY_BYTES = 32 * 1024 * 1024
# Request headers the renderer doesn't pass on when it makes a request for the browser:
# connection-level ones, and the ones httpx sets itself.
_DROPPED_REQUEST_HEADERS = frozenset(
    {
        "accept-encoding",
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
# Request headers that stay with the first origin when a redirect crosses to another.
_FIRST_PARTY_HEADERS = frozenset({"authorization", "cookie"})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
# Response headers that described the bytes on the wire, not the decoded body handed back.
_DROPPED_RESPONSE_HEADERS = frozenset(
    {"connection", "content-encoding", "content-length", "keep-alive", "transfer-encoding"}
)


class RendererUnavailableError(RuntimeError):
    """The renderer can't run here (the browser or the Playwright package is missing)."""


@dataclass(frozen=True, slots=True)
class RenderLimits:
    timeout_seconds: float = 20.0  # navigation, up to the load event
    settle_seconds: float = 2.0  # then wait at most this long for the network to go quiet
    concurrency: int = 2  # pages rendered at once per process
    browser_path: str | None = None  # a Chromium binary instead of Playwright's own
    user_agent: str | None = None  # None keeps the browser's own
    # Per request with the address guard on, and per script body kept for the cloaking check.
    max_response_bytes: int = 5 * 1024 * 1024
    max_redirects: int = 5  # per request, with the address guard on


@dataclass(frozen=True, slots=True)
class RenderedScript:
    """One script the browser saw while the page ran."""

    src: str | None  # absolute URL; None for an inline element
    body: str | None = None  # inline elements: their text
    type_attribute: str | None = None
    integrity: str | None = None
    crossorigin: str | None = None
    referrerpolicy: str | None = None
    nonce: str | None = None
    is_async: bool = False
    is_defer: bool = False
    nomodule: bool = False
    element: bool = True  # False: requested with no <script> element (a module import)
    connected: bool = True  # the element was still in the document when rendering ended
    initiator: str | None = None  # URL of the script that loaded it, when known


@dataclass(frozen=True, slots=True)
class RenderedBody:
    """The body of one script the browser downloaded for the page."""

    url: str  # the URL the page asked for (before any redirect), without a fragment
    body: bytes  # decoded (content-encoding removed), as the browser ran it
    content_type: str | None = None


@dataclass(slots=True)
class RenderResult:
    url: str
    status: RenderStatus
    final_url: str | None = None
    scripts: list[RenderedScript] = field(default_factory=list)
    error: str | None = None
    elapsed_ms: int = 0
    blocked_requests: int = 0  # images, media and fonts not downloaded
    guarded_requests: int = 0  # hops made for the browser through the address guard
    refused_requests: int = 0  # of those, refused for a non-public address
    refused: list[str] = field(default_factory=list)  # their URLs, first few, deduplicated
    websockets_closed: int = 0  # off-site WebSockets closed because the guard was on
    # The script bodies the browser received, by URL, and how many couldn't be kept (too
    # large, over the page's budget, or unreadable).
    bodies: dict[str, RenderedBody] = field(default_factory=dict)
    bodies_skipped: int = 0


class Renderer(Protocol):
    async def render(self, url: str, allowed_origins: Sequence[str]) -> RenderResult:
        """Load ``url`` and report its scripts. Never raises; failures are results."""
        ...

    async def aclose(self) -> None: ...


def unavailable(url: str) -> RenderResult:
    """The result for a site that asks for rendering when no renderer is configured."""
    return RenderResult(
        url,
        RenderStatus.UNAVAILABLE,
        error="the site renders pages but no renderer is configured (set SENTINEL_RENDERER)",
    )


# Merging


@dataclass(frozen=True, slots=True)
class MergeStats:
    added: int = 0
    detached: int = 0


def _normalize_newlines(text: str) -> str:
    # Browsers normalize CR and CRLF to LF before parsing; the static parser doesn't.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _http_url(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip()
    try:
        scheme = urlsplit(value).scheme.lower()
    except ValueError:
        return None
    if scheme not in ("http", "https") or len(value) > MAX_URL_LENGTH:
        return None
    return urldefrag(value).url


def merge_rendered(
    inventory: PageInventory, rendered: RenderResult, *, max_inline_bytes: int = 5 * 1024 * 1024
) -> MergeStats:
    """Append the scripts only the rendered page had to ``inventory``, in the order seen.

    A rendered external script is new when its URL isn't one the HTML references; an
    inline one when its text (newlines normalized) isn't one of the HTML's inline blocks,
    counting duplicates. Data blocks are skipped as in the HTML, ``data:`` URLs become inline
    bodies, and sources that can't be fetched (``blob:``) become warnings.
    """
    static_srcs = {p.src for p in inventory.scripts if p.src is not None}
    static_bodies = Counter(
        _normalize_newlines(p.body) for p in inventory.scripts if p.body is not None
    )
    if rendered.refused_requests:
        listed = ", ".join(url[:200] for url in rendered.refused[:3])
        more = len(rendered.refused) - 3
        inventory.warnings.append(
            f"the address guard refused {rendered.refused_requests} request(s) the rendered "
            f"page made to non-public addresses: {listed}"
            + (f" and {more} more" if more > 0 else "")
        )
    position = len(inventory.scripts)
    inline = sum(1 for p in inventory.scripts if p.is_inline)
    added = detached = 0
    for script in rendered.scripts:
        if added >= MAX_RENDERED_SCRIPTS:
            inventory.warnings.append(
                f"rendering found more than {MAX_RENDERED_SCRIPTS} scripts; the rest were skipped"
            )
            break
        script_type = classify_type(script.type_attribute)
        if script_type is None:
            continue
        src = body = None
        if script.src is not None:
            raw = script.src.strip()
            if raw[:5].lower() == "data:":
                body = decode_data_url(raw)
                if body is None:
                    inventory.warnings.append("rendered page: skipped an invalid data: URL")
                    continue
            else:
                src = _http_url(raw)
                if src is None:
                    inventory.warnings.append(
                        f"rendered page loaded a script from a URL that can't be fetched: "
                        f"{raw[:80]}"
                    )
                    continue
                if src in static_srcs:
                    continue
                static_srcs.add(src)
        else:
            body = script.body or ""
            if not body.strip():
                continue  # an empty element runs nothing (until it's given a src or text)
        if body is not None:
            key = _normalize_newlines(body)
            if static_bodies[key] > 0:
                static_bodies[key] -= 1
                continue
            if len(body.encode("utf-8")) > max_inline_bytes:
                inventory.warnings.append(
                    f"rendered page: skipped an injected inline script over {max_inline_bytes} "
                    "bytes"
                )
                continue
        position += 1
        inline_index = None
        if src is None:
            inline += 1
            inline_index = inline
        discovery = ScriptDiscovery.INJECTED if script.element else ScriptDiscovery.IMPORTED
        is_detached = script.element and not script.connected
        detached += is_detached
        added += 1
        inventory.scripts.append(
            ParsedScript(
                position=position,
                script_type=script_type,
                type_attribute=script.type_attribute,
                src=src,
                body=body,
                inline_index=inline_index,
                integrity=(script.integrity or "").strip() or None,
                crossorigin=script.crossorigin,
                referrerpolicy=script.referrerpolicy,
                nonce=script.nonce or None,
                is_async=script.is_async,
                is_defer=script.is_defer,
                nomodule=script.nomodule,
                discovery=discovery,
                initiator=_http_url(script.initiator),
                detached=is_detached,
            )
        )
        if is_detached:
            inventory.warnings.append(
                f"a script removed its element after loading: {(src or 'inline script')[:200]}"
            )
    return MergeStats(added, detached)


# A fake for tests and demos


class FakeRenderer:
    """Canned results by page URL. A URL without one renders with no scripts; an exception
    makes that page's render fail with its message. ``bodies`` holds, per page URL, the
    script bodies the browser "received" by script URL."""

    def __init__(
        self,
        pages: Mapping[str, Sequence[RenderedScript] | Exception] | None = None,
        bodies: Mapping[str, Mapping[str, bytes | str]] | None = None,
    ) -> None:
        self.pages = dict(pages or {})
        self.bodies = {page: dict(scripts) for page, scripts in (bodies or {}).items()}
        self.calls: list[tuple[str, tuple[str, ...]]] = []
        self.closed = False

    async def render(self, url: str, allowed_origins: Sequence[str]) -> RenderResult:
        self.calls.append((url, tuple(allowed_origins)))
        canned = self.pages.get(url, ())
        if isinstance(canned, Exception):
            return RenderResult(url, RenderStatus.FAILED, error=_describe(canned))
        bodies = {
            src: RenderedBody(
                src,
                body.encode("utf-8") if isinstance(body, str) else body,
                "text/javascript",
            )
            for src, body in self.bodies.get(url, {}).items()
        }
        return RenderResult(
            url, RenderStatus.OK, final_url=url, scripts=list(canned), bodies=bodies
        )

    async def aclose(self) -> None:
        self.closed = True


def _describe(exc: BaseException) -> str:
    message = str(exc).strip().splitlines()
    return f"{type(exc).__name__}: {message[0]}"[:1024] if message else type(exc).__name__


# The Playwright renderer

# Runs in an isolated world before any page script. It keeps every <script> element that
# enters the document, with the attributes it had on insertion, and hands back the list
# (plus whether each element is still connected) when asked.
_RECORDER = """
(() => {
  const seen = new Map();
  const attr = (el, name) => (el.hasAttribute(name) ? el.getAttribute(name) : null);
  const read = (el) => {
    const svg = !(el instanceof HTMLScriptElement);
    let src = null;
    const raw = svg ? attr(el, "href") ?? attr(el, "xlink:href") : attr(el, "src");
    if (raw !== null) {
      try { src = new URL(raw, document.baseURI).href; } catch { src = raw; }
    }
    return {
      src,
      body: src === null ? (svg ? el.textContent : el.text) : null,
      type_attribute: attr(el, "type"),
      integrity: attr(el, "integrity"),
      crossorigin: attr(el, "crossorigin"),
      referrerpolicy: attr(el, "referrerpolicy"),
      nonce: el.nonce || attr(el, "nonce"),
      is_async: el.hasAttribute("async"),
      is_defer: el.hasAttribute("defer"),
      nomodule: el.hasAttribute("nomodule"),
    };
  };
  const record = (el) => { if (!seen.has(el)) seen.set(el, read(el)); };
  const visit = (node) => {
    if (node.nodeType !== 1) return;
    if (node.localName === "script") record(node);
    else for (const el of node.querySelectorAll("script")) record(el);
  };
  new MutationObserver((mutations) => {
    for (const m of mutations) for (const node of m.addedNodes) visit(node);
  }).observe(document, { childList: true, subtree: true });
  globalThis.__sentinelScripts = () => {
    for (const el of document.querySelectorAll("script")) record(el);
    const out = [];
    for (const [el, first] of seen) {
      // An element inserted empty and given its source later runs what it got later.
      const late = first.src === null && !first.body ? read(el) : first;
      out.push({ ...late, connected: el.isConnected });
    }
    return JSON.stringify(out);
  };
})();
"""


def _initiator(event: Mapping[str, Any]) -> str | None:
    initiator = event.get("initiator") or {}
    if initiator.get("type") == "parser":
        return None
    for frame in (initiator.get("stack") or {}).get("callFrames") or []:
        if frame.get("url"):
            return str(frame["url"])
    url = initiator.get("url")
    return str(url) if url else None


def combine(
    elements: Sequence[Mapping[str, Any]], requests: Sequence[tuple[str, str | None]]
) -> list[RenderedScript]:
    """The page's scripts from the recorder's elements and the script requests seen.

    A request whose URL matches an element's ``src`` gives that element its initiator;
    the others are scripts with no element (module imports). Requests come in the order the
    browser made them; duplicates are kept once.
    """
    initiators: dict[str, str | None] = {}
    for url, initiator in requests:
        initiators.setdefault(urldefrag(url).url, initiator)
    scripts: list[RenderedScript] = []
    element_srcs: set[str] = set()
    for item in elements:
        src = item.get("src")
        key = urldefrag(src).url if isinstance(src, str) else None
        if key is not None:
            element_srcs.add(key)
        scripts.append(
            RenderedScript(
                src=src if isinstance(src, str) else None,
                body=item.get("body") if isinstance(item.get("body"), str) else None,
                type_attribute=item.get("type_attribute"),
                integrity=item.get("integrity"),
                crossorigin=item.get("crossorigin"),
                referrerpolicy=item.get("referrerpolicy"),
                nonce=item.get("nonce") or None,
                is_async=bool(item.get("is_async")),
                is_defer=bool(item.get("is_defer")),
                nomodule=bool(item.get("nomodule")),
                connected=bool(item.get("connected", True)),
                initiator=initiators.get(key) if key is not None else None,
            )
        )
    for url, initiator in initiators.items():
        if url not in element_srcs:
            element_srcs.add(url)
            # Only module graphs load scripts without an element of their own.
            scripts.append(
                RenderedScript(src=url, type_attribute="module", element=False, initiator=initiator)
            )
    return scripts


def _off_site(url: str, origins: list[str]) -> bool:
    """Whether a request to ``url`` leaves the site's own origins (WebSockets included)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    scheme = {"ws": "http", "wss": "https"}.get(parts.scheme.lower(), parts.scheme.lower())
    return not is_allowed(parts._replace(scheme=scheme).geturl(), origins)


def _blocked(exc: BaseException) -> bool:
    """Whether an httpx error came from the guard refusing an address (httpx wraps it)."""
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, BlockedAddressError):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


class _BodyCollector:
    """Keeps the bodies of the scripts the main frame downloads during one render.

    Playwright reports each response as an event; reading its body is a round trip, so
    each read is a task and :meth:`finish` waits for them before the context closes. The
    first 2xx body per URL is kept, keyed by the URL the page asked for (redirects are
    followed back to it), as long as it fits ``max_body`` and the page's ``max_total``.
    """

    def __init__(self, main_frame: Any, *, max_body: int, max_total: int) -> None:
        self.main_frame = main_frame
        self.max_body = max_body
        self.max_total = max_total
        self.bodies: dict[str, RenderedBody] = {}
        self.skipped = 0
        self._total = 0
        self._claimed: set[str] = set()
        self._tasks: list[asyncio.Task[None]] = []

    def on_response(self, response: Response) -> None:
        request = response.request
        if request.resource_type != "script" or not 200 <= response.status < 300:
            return
        try:
            if request.frame != self.main_frame:
                return
        except Exception:  # pragma: no cover - requests without a frame (workers)
            return
        first = request
        while first.redirected_from is not None:
            first = first.redirected_from
        url = _http_url(first.url)
        if url is None or url in self._claimed:
            return
        self._claimed.add(url)
        length = response.headers.get("content-length", "")
        if length.isdigit() and int(length) > self.max_body:
            self.skipped += 1
            return
        self._tasks.append(asyncio.ensure_future(self._read(url, response)))

    async def _read(self, url: str, response: Response) -> None:
        try:
            body = await response.body()
        except Exception:
            self.skipped += 1
            return
        if len(body) > self.max_body or self._total + len(body) > self.max_total:
            self.skipped += 1
            return
        self._total += len(body)
        self.bodies[url] = RenderedBody(url, body, response.headers.get("content-type"))

    async def finish(self, timeout: float) -> None:
        """Wait up to ``timeout`` seconds for the reads; the ones still running are skipped."""
        if not self._tasks:
            return
        _, pending = await asyncio.wait(self._tasks, timeout=timeout)
        for task in pending:
            task.cancel()
            self.skipped += 1


class _ResponseTooLargeError(Exception):
    pass


@dataclass(slots=True)
class _Guarded:
    """What the address guard did during one render."""

    forwarded: int = 0
    refused_count: int = 0
    refused: list[str] = field(default_factory=list)
    websockets_closed: int = 0
    left_allowlist: str | None = None  # where the page's own navigation was redirected

    def refuse(self, url: str) -> None:
        self.refused_count += 1
        if url not in self.refused and len(self.refused) < MAX_REFUSED_LISTED:
            self.refused.append(url)


class PlaywrightRenderer:
    """Renders pages in headless Chromium (needs ``pip install 'script-sentinel[render]'``
    and ``playwright install chromium``, or ``SENTINEL_RENDER_BROWSER_PATH``).

    With an ``address_guard``, the renderer makes the browser's requests itself, through
    the guard off the site's origins (see the module docstring).
    """

    def __init__(
        self,
        limits: RenderLimits | None = None,
        *,
        address_guard: AddressGuard | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limits = limits or RenderLimits()
        self.address_guard = address_guard
        self._clock = clock
        self._semaphore = asyncio.Semaphore(max(1, self.limits.concurrency))
        self._lock = asyncio.Lock()
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        # (the site's own origins, everything else through the guard)
        self._clients: tuple[httpx.AsyncClient, httpx.AsyncClient] | None = None

    def _make_clients(self) -> tuple[httpx.AsyncClient, httpx.AsyncClient] | None:
        if self.address_guard is None:
            return None
        if self._clients is None:

            def client(transport: httpx.AsyncBaseTransport | None) -> httpx.AsyncClient:
                return httpx.AsyncClient(
                    transport=transport,
                    follow_redirects=False,  # followed by hand, choosing a client per hop
                    timeout=httpx.Timeout(self.limits.timeout_seconds),
                    trust_env=False,
                )

            self._clients = (client(None), client(self.address_guard.transport()))
        return self._clients

    async def _launch(self) -> Browser:
        async with self._lock:
            if self._browser is None or not self._browser.is_connected():
                try:
                    from playwright.async_api import async_playwright
                except ImportError as exc:
                    raise RendererUnavailableError(
                        "Playwright isn't installed: pip install 'script-sentinel[render]' "
                        "and run: playwright install chromium"
                    ) from exc
                if self._playwright is None:
                    self._playwright = await async_playwright().start()
                self._browser = await self._playwright.chromium.launch(
                    executable_path=self.limits.browser_path
                )
            return self._browser

    async def aclose(self) -> None:
        async with self._lock:
            if self._browser is not None:
                with suppress(Exception):
                    await self._browser.close()
                self._browser = None
            if self._playwright is not None:
                with suppress(Exception):
                    await self._playwright.stop()
                self._playwright = None
            if self._clients is not None:
                for client in self._clients:
                    await client.aclose()
                self._clients = None

    async def render(self, url: str, allowed_origins: Sequence[str]) -> RenderResult:
        started = self._clock()
        async with self._semaphore:
            try:
                browser = await self._launch()
                # The navigation and settle timeouts bound the work; this is a backstop.
                budget = self.limits.timeout_seconds + self.limits.settle_seconds + 10
                result = await asyncio.wait_for(
                    self._render(browser, url, list(allowed_origins)), budget
                )
            except Exception as exc:
                result = RenderResult(url, RenderStatus.FAILED, error=_describe(exc))
        result.elapsed_ms = int((self._clock() - started) * 1000)
        return result

    async def _render(self, browser: Browser, url: str, origins: list[str]) -> RenderResult:
        context = await browser.new_context(
            user_agent=self.limits.user_agent, service_workers="block"
        )
        try:
            page = await context.new_page()
            cdp = await context.new_cdp_session(page)
            worlds: list[tuple[str, int]] = []  # (frame id, context id) of our world
            requests: list[tuple[str, str, str | None]] = []  # (frame id, url, initiator)
            blocked = 0

            def on_context(event: dict[str, Any]) -> None:
                ctx = event["context"]
                if ctx.get("name") == _WORLD:
                    worlds.append(((ctx.get("auxData") or {}).get("frameId", ""), ctx["id"]))

            def on_request(event: dict[str, Any]) -> None:
                if event.get("type") == "Script" and _http_url(event["request"]["url"]):
                    requests.append(
                        (event.get("frameId", ""), event["request"]["url"], _initiator(event))
                    )

            cdp.on("Runtime.executionContextCreated", on_context)
            cdp.on("Network.requestWillBeSent", on_request)
            await cdp.send("Page.enable")
            await cdp.send("Runtime.enable")
            await cdp.send("Network.enable")
            await cdp.send(
                "Page.addScriptToEvaluateOnNewDocument", {"source": _RECORDER, "worldName": _WORLD}
            )
            clients = self._make_clients()
            guarded = _Guarded()
            navigations = 0

            async def route(route: Route) -> None:
                nonlocal blocked, navigations
                request = route.request
                navigation = request.is_navigation_request() and request.frame == page.main_frame
                navigations += navigation
                if request.resource_type in BLOCKED_RESOURCE_TYPES:
                    blocked += 1
                    await route.abort("blockedbyclient")
                elif navigation and not is_allowed(request.url, origins):
                    # A 204 answer to a navigation leaves the browser on the current page
                    # (aborting it would replace the page with an error page).
                    await route.fulfill(status=204)
                elif clients is not None:
                    await self._forward(
                        route,
                        request,
                        origins,
                        clients,
                        guarded,
                        navigation=navigation,
                        first=navigation and navigations == 1,
                    )
                else:
                    await route.continue_()

            async def close_socket(ws: WebSocketRoute) -> None:
                guarded.websockets_closed += 1
                await ws.close(code=1008, reason="script-sentinel: off-site WebSocket")

            def left(where: str) -> RenderResult:
                return RenderResult(
                    url,
                    RenderStatus.FAILED,
                    final_url=where,
                    error=f"the page navigated off the allowlist to {where[:200]}",
                )

            collector = _BodyCollector(
                page.main_frame,
                max_body=self.limits.max_response_bytes,
                max_total=MAX_RENDERED_BODY_BYTES,
            )
            page.on("response", collector.on_response)
            await context.route("**/*", route)
            if clients is not None:
                await context.route_web_socket(lambda u: _off_site(u, origins), close_socket)
            timeout = self.limits.timeout_seconds * 1000
            # Wait for the load event separately: a navigation the page starts and the
            # route answers with a 204 never commits, and goto would wait for it.
            try:
                await page.goto(url, wait_until="commit", timeout=timeout)
            except Exception:
                if guarded.left_allowlist is not None:  # the page redirected off it
                    return left(guarded.left_allowlist)
                raise
            await page.wait_for_function(
                "document.readyState === 'complete'", timeout=timeout, polling=100
            )
            with suppress(Exception):
                await page.wait_for_load_state(
                    "networkidle", timeout=self.limits.settle_seconds * 1000
                )
            final_url = page.url
            if not is_allowed(final_url, origins):
                return left(final_url)
            tree = await cdp.send("Page.getFrameTree")
            main_frame = tree["frameTree"]["frame"]["id"]
            ours = [ctx for frame, ctx in worlds if frame == main_frame]
            if not ours:  # pragma: no cover - defensive: Chromium always creates it
                raise RendererUnavailableError("the recorder didn't start in the page")
            evaluated = await cdp.send(
                "Runtime.evaluate",
                {
                    "expression": "globalThis.__sentinelScripts()",
                    "contextId": ours[-1],
                    "returnByValue": True,
                },
            )
            elements = json.loads(evaluated["result"]["value"])
            scripts = combine(elements, [(u, i) for frame, u, i in requests if frame == main_frame])
            await collector.finish(self.limits.settle_seconds + 5)
            return RenderResult(
                url,
                RenderStatus.OK,
                final_url=final_url,
                scripts=scripts,
                blocked_requests=blocked,
                guarded_requests=guarded.forwarded,
                refused_requests=guarded.refused_count,
                refused=guarded.refused,
                websockets_closed=guarded.websockets_closed,
                bodies=collector.bodies,
                bodies_skipped=collector.skipped,
            )
        finally:
            with suppress(Exception):
                await context.close()

    async def _forward(
        self,
        route: Route,
        request: Request,
        origins: list[str],
        clients: tuple[httpx.AsyncClient, httpx.AsyncClient],
        guarded: _Guarded,
        *,
        navigation: bool,
        first: bool,
    ) -> None:
        """Make ``request`` for the browser and hand it the final answer.

        Redirects are followed here, up to ``max_redirects``: hops on the site's origins
        directly, the others through the guard (cookies and credentials stay with the first
        origin). A redirect of the main frame off the allowlist stops: the first navigation
        fails (and the render with it), a later one leaves the page where it was, as a
        script's navigation off the allowlist does. Bodies are decoded here, so the encoding
        headers go.
        """
        start = origin_of(request.url)
        method = request.method
        body = request.post_data_buffer
        headers = {
            name: value
            for name, value in (await request.all_headers()).items()
            if not name.startswith(":") and name.lower() not in _DROPPED_REQUEST_HEADERS
        }
        headers["accept-encoding"] = "gzip, deflate"
        current = request.url
        try:
            async with asyncio.timeout(self.limits.timeout_seconds):
                for _ in range(self.limits.max_redirects + 1):
                    off_site = _off_site(current, origins)
                    if navigation and off_site:
                        guarded.left_allowlist = current
                        if first:
                            await route.abort("blockedbyclient")
                        else:
                            await route.fulfill(status=204)
                        return
                    hop_headers = (
                        headers
                        if origin_of(current) == start
                        else {k: v for k, v in headers.items() if k not in _FIRST_PARTY_HEADERS}
                    )
                    guarded.forwarded += off_site
                    client = clients[1] if off_site else clients[0]
                    async with client.stream(
                        method, current, headers=hop_headers, content=body
                    ) as response:
                        location = response.headers.get("location")
                        if response.status_code in _REDIRECTS and location:
                            current = urljoin(current, location)
                            if urlsplit(current).scheme not in ("http", "https"):
                                break
                            if response.status_code == 303 or (
                                response.status_code in (301, 302) and method == "POST"
                            ):
                                method, body = "GET", None
                            continue
                        chunks: list[bytes] = []
                        total = 0
                        async for chunk in response.aiter_bytes():
                            total += len(chunk)
                            if total > self.limits.max_response_bytes:
                                raise _ResponseTooLargeError
                            chunks.append(chunk)
                        break
                else:
                    response = None  # too many redirects
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, _ResponseTooLargeError) as exc:
            if _blocked(exc):
                guarded.refuse(current)
                await route.abort("addressunreachable")
            else:
                await route.abort("failed")
            return
        if response is None or response.status_code in _REDIRECTS:
            await route.abort("failed")  # too many redirects, or one to a non-http(s) URL
            return
        merged: dict[str, str] = {}
        for name, value in response.headers.multi_items():
            key = name.lower()
            if key in _DROPPED_RESPONSE_HEADERS:
                continue
            if key in merged:
                # Playwright takes one string per header; it splits set-cookie on newlines.
                merged[key] += ("\n" if key == "set-cookie" else ", ") + value
            else:
                merged[key] = value
        await route.fulfill(status=response.status_code, headers=merged, body=b"".join(chunks))
