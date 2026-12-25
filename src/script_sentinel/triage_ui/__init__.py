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

With ``SENTINEL_TRIAGE_OIDC_CLIENT_ID`` the page also signs people in through the identity
provider: ``GET /triage/config`` tells it where to send them, and ``POST /triage/token``
exchanges the code they come back with (see :mod:`script_sentinel.oidc_login`). The token
it hands back is the bearer the page then sends to ``/v1``, so signing in this way grants
nothing a pasted token wouldn't.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Header, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from script_sentinel.api.auth import client_address
from script_sentinel.metrics import TRIAGE_SIGN_INS
from script_sentinel.oidc import ProviderUnavailableError
from script_sentinel.oidc_login import MAX_CODE_LENGTH, VERIFIER, LoginClient, LoginError
from script_sentinel.ratelimit import AttemptThrottle, retry_after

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

MAX_TOKEN_REQUEST = 16 * 1024
# What the page gets back holds a token: no cache may keep it.
NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


class TokenIn(BaseModel):
    """What the page posts after the provider sent the browser back with a code."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=MAX_CODE_LENGTH)
    code_verifier: str = Field(pattern=VERIFIER.pattern)
    redirect_uri: str = Field(min_length=1, max_length=1024)
    nonce: str | None = Field(default=None, min_length=16, max_length=256)


def _answer(code: int, body: dict[str, Any], **headers: str) -> JSONResponse:
    return JSONResponse(body, status_code=code, headers={**NO_STORE, **headers})


def _sign_in_refused(outcome: str, code: int, detail: str, **headers: str) -> JSONResponse:
    TRIAGE_SIGN_INS.labels(outcome).inc()
    return _answer(code, {"detail": detail}, **headers)


def redirect_url(request: Request, login: LoginClient) -> str:
    """Where the provider sends people back: the configured URL, or this page's."""
    return login.config.redirect_url or str(request.url_for("triage_page"))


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

    @api.get("/triage/config")
    async def triage_config(request: Request) -> JSONResponse:
        """How the page may sign people in: ``sign_in`` is null unless an identity
        provider client is configured and its endpoints are known."""
        login: LoginClient | None = request.app.state.triage_login
        if login is None:
            return _answer(200, {"sign_in": None})
        try:
            endpoints = await login.endpoints()
        except ProviderUnavailableError:
            return _answer(
                200, {"sign_in": None, "problem": "the identity provider can't be reached"}
            )
        issuer = request.app.state.oidc.config.issuer
        return _answer(
            200,
            {
                "sign_in": {
                    "provider": urlsplit(issuer).hostname,
                    "authorization_endpoint": endpoints.authorization,
                    "client_id": login.config.client_id,
                    "scope": login.config.scope,
                    "redirect_uri": redirect_url(request, login),
                    "nonce": login.config.token == "id_token",
                }
            },
        )

    @api.post("/triage/token")
    async def triage_token(request: Request) -> JSONResponse:
        """Exchange the code the provider sent the browser back with for a token."""
        login: LoginClient | None = request.app.state.triage_login
        if login is None:
            return _answer(404, {"detail": "signing in through the identity provider is off"})
        # JSON only: a cross-site form can't send it without a preflight this denies.
        kind = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if kind != "application/json":
            return _sign_in_refused("malformed", 415, "send the code as application/json")
        throttle: AttemptThrottle | None = request.app.state.auth_throttle
        address = client_address(request)
        if throttle is not None and (wait := await throttle.wait(address)):
            return _sign_in_refused(
                "throttled",
                429,
                "too many failed sign-ins from this address; try again later",
                **{"Retry-After": retry_after(wait)},
            )
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_TOKEN_REQUEST:
                return _sign_in_refused("malformed", 413, "the request is too large")
        try:
            sent = TokenIn.model_validate_json(bytes(body))
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
            )
            return _sign_in_refused("malformed", 422, problems or "the request is not valid")
        if sent.redirect_uri != redirect_url(request, login):
            return _sign_in_refused(
                "malformed", 400, "the redirect URL is not this page's registered one"
            )
        try:
            signed_in = await login.exchange(
                sent.code, sent.code_verifier, sent.redirect_uri, sent.nonce
            )
        except LoginError as exc:
            if throttle is not None and exc.counted:
                await throttle.fail(address)
            return _sign_in_refused(exc.outcome, exc.status, str(exc))
        except ProviderUnavailableError as exc:
            return _sign_in_refused(
                "unavailable",
                503,
                "the identity provider can't be reached to finish signing in; try again later",
                **{"Retry-After": retry_after(exc.retry_after)},
            )
        TRIAGE_SIGN_INS.labels("ok").inc()
        identity = signed_in.identity
        return _answer(
            200,
            {
                "token": signed_in.token,
                "token_type": "Bearer",
                "actor": identity.actor,
                "expires_at": datetime.fromtimestamp(identity.expires_at, UTC).isoformat(),
            },
        )

    return api


__all__ = ["SECURITY_HEADERS", "triage_ui_router"]
