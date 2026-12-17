"""Cloaking: does the browser get the same script the scanner downloads?

A skimmer that cloaks serves its payload only to what looks like a shopper's browser and
clean code to everything else, scanners included. Hashing what the scanner's own fetcher
downloaded can't see that. For a site that renders its pages, the browser keeps the body
of every script it received (see :mod:`script_sentinel.render`), and :func:`check_bodies`
compares each one with the fetcher's body for the same URL:

* the same bytes: ``match``;
* different bytes: the fetcher downloads the script once more. When it gets its first body
  again, the script answers the fetcher consistently and the browser differently:
  ``differs``. The browser's body is then recorded as a version the script served, and
  the findings raise ``script.cloaked`` with the diff from the fetcher's body;
* when the second download differs from the first too, the script changes on every
  request (a timestamp or a nonce in it), so the comparison says nothing: ``volatile``;
* when the second download fails, or the fetcher never got a body: ``unchecked``.

The fetcher downloads scripts after the browser rendered the pages, so a deploy that lands
in between can look like a difference once; the next scan settles it. A vendor that
serves different builds on purpose (by user agent, say) is accepted by approving the
browser's body: an approved body raises nothing.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from script_sentinel.db.models import RenderCheck, ScriptFetchOutcome
from script_sentinel.fetch import PageFetcher
from script_sentinel.render import RenderedBody
from script_sentinel.versions import BodyDigest, digest_body

if TYPE_CHECKING:  # pragma: no cover
    from script_sentinel.scanner import FetchedScript, PageResult


@dataclass(frozen=True, slots=True)
class BodyCheck:
    """How the body the browser received for one URL compares with the fetcher's."""

    url: str
    outcome: RenderCheck
    rendered: BodyDigest  # what the browser received
    refetched_sha384: str | None = None  # the fetcher's second download, when one was made


def rendered_bodies(results: Sequence[PageResult]) -> dict[str, RenderedBody]:
    """The script bodies the browser received across the scan's pages, first one per URL."""
    bodies: dict[str, RenderedBody] = {}
    for result in results:
        if result.render is not None:
            for url, body in result.render.bodies.items():
                bodies.setdefault(url, body)
    return bodies


async def check_bodies(
    results: Sequence[PageResult],
    scripts: Mapping[str, FetchedScript],
    fetcher: PageFetcher,
    *,
    trusted_origins: Sequence[str] = (),
    concurrency: int = 4,
) -> dict[str, BodyCheck]:
    """Compare every script body the browser received with the fetcher's (module docs).

    Only URLs the scan fetched are checked; a body only the browser saw for a URL the
    inventory doesn't hold (one over the rendering cap) has nothing to be compared with.
    """
    bodies = rendered_bodies(results)
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def one(url: str, body: RenderedBody) -> BodyCheck:
        rendered = await asyncio.to_thread(digest_body, body.body, body.content_type)
        fetched = scripts[url].digest
        if fetched is None:
            return BodyCheck(url, RenderCheck.UNCHECKED, rendered)
        if rendered.sha384 == fetched.sha384:
            return BodyCheck(url, RenderCheck.MATCH, rendered)
        async with semaphore:
            again = await fetcher.fetch_script(url, trusted_origins=trusted_origins)
        if again.outcome is not ScriptFetchOutcome.OK or again.body is None:
            return BodyCheck(url, RenderCheck.UNCHECKED, rendered)
        refetched = await asyncio.to_thread(lambda: hashlib.sha384(again.body or b"").hexdigest())
        outcome = RenderCheck.DIFFERS if refetched == fetched.sha384 else RenderCheck.VOLATILE
        return BodyCheck(url, outcome, rendered, refetched)

    checks = await asyncio.gather(
        *(one(url, body) for url, body in sorted(bodies.items()) if url in scripts)
    )
    return {check.url: check for check in checks}
