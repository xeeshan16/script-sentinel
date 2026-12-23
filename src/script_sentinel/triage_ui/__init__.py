"""The triage page: a small front end over the REST API, served at ``/triage``.

Three static files and no build step. The page holds no logic the API lacks and no data of
its own: it signs in with the same API key or identity-provider token as any client, and
reads and changes things through ``/v1`` (scripts, approvals, findings, evidence). So it
can be turned off (``SENTINEL_TRIAGE_UI_ENABLED=false``) or replaced without losing
anything, and serving it grants nothing: every request it makes is authorized as usual.

What it shows is hostile by nature: a finding's diff is a skimmer's code, and a locator is
a URL an attacker chose. So the page never builds HTML from data and never turns a locator
into a link, and the content security policy backs that up: scripts and styles only from
this origin, no inline code, no HTML strings (trusted types), no framing, and requests
only to this origin.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from importlib.resources import files
from typing import Annotated

from fastapi import APIRouter, Header, Response, status

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
        "require-trusted-types-for 'script'; trusted-types 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    # Revalidate every time: a page and a script from two versions must not meet.
    "Cache-Control": "no-cache",
}


@dataclass(frozen=True, slots=True)
class Asset:
    body: bytes
    media_type: str
    etag: str

    @classmethod
    def load(cls, name: str, media_type: str) -> Asset:
        body = files(__package__).joinpath(name).read_bytes()
        return cls(body, media_type, f'"{hashlib.sha256(body).hexdigest()[:32]}"')

    def response(self, if_none_match: str | None) -> Response:
        headers = {**SECURITY_HEADERS, "ETag": self.etag}
        seen = [tag.strip().removeprefix("W/") for tag in (if_none_match or "").split(",")]
        if self.etag in seen:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        return Response(self.body, media_type=self.media_type, headers=headers)


IfNoneMatch = Annotated[str | None, Header()]


def triage_ui_router() -> APIRouter:
    """``/triage`` and its two assets. The page uses relative URLs, so it also works
    behind a proxy that adds a path prefix."""
    page = Asset.load("index.html", "text/html")
    script = Asset.load("app.js", "text/javascript")
    style = Asset.load("app.css", "text/css")
    api = APIRouter(include_in_schema=False)

    @api.get("/triage")
    async def triage_page(if_none_match: IfNoneMatch = None) -> Response:
        return page.response(if_none_match)

    @api.get("/triage/app.js")
    async def triage_script(if_none_match: IfNoneMatch = None) -> Response:
        return script.response(if_none_match)

    @api.get("/triage/app.css")
    async def triage_style(if_none_match: IfNoneMatch = None) -> Response:
        return style.response(if_none_match)

    return api


__all__ = ["SECURITY_HEADERS", "triage_ui_router"]
