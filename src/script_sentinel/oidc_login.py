"""Signing in on the triage page with the identity provider: the authorization code flow
with PKCE (RFC 7636), with this service exchanging the code.

:mod:`script_sentinel.oidc` is the resource server's half: it checks tokens. This module
is the client's half, so people don't have to paste a token into the triage page.

**The flow.** The page makes a PKCE verifier, a ``state`` and a ``nonce``, keeps them in
the tab's ``sessionStorage`` and sends the browser to the provider's authorization
endpoint (from ``GET /triage/config``). The provider sends it back to the page with a
code. The page posts the code and the verifier to ``POST /triage/token`` on this origin,
and this module exchanges them at the provider's token endpoint.

**Why the exchange happens here** and not in the browser: the page's content security
policy can keep ``connect-src 'self'`` (the provider's token endpoint needn't allow CORS),
a confidential client's secret stays on the server (``SENTINEL_TRIAGE_OIDC_CLIENT_SECRET``),
and the token handed back has already been checked by the same
:class:`~script_sentinel.oidc.TokenVerifier` the API uses, so a misconfigured audience or
role map is reported at sign-in, not as a 401 on the first click. Only the one token the
page needs goes back (``SENTINEL_TRIAGE_OIDC_TOKEN``: the ID token by default, or the
access token); a refresh token is dropped, so a sign-in lasts as long as that token.

**What it doesn't do.** It keeps no session: no cookie is set, and the page sends the
token as a bearer like any client, so there is nothing to forge across sites. The
endpoint only relays a code to the provider with this service's client id; the code is
bound to the verifier the page made (PKCE) and to the registered redirect URL, and an ID
token must carry the nonce the page made.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import quote

import httpx
import jwt

from script_sentinel.auth import AuthError
from script_sentinel.oidc import (
    HTTP_TIMEOUT,
    KEYS_TTL,
    REFRESH_COOLDOWN,
    Identity,
    OidcConfig,
    OidcConfigError,
    ProviderUnavailableError,
    TokenVerifier,
    _check_url,
    _ProviderError,
    discover,
    provider_url,
    read_capped,
)

TokenKind = Literal["id_token", "access_token"]

# RFC 7636 4.1: 43 to 128 characters from the unreserved set.
VERIFIER = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
MAX_CODE_LENGTH = 4096
MAX_DESCRIPTION = 300
# RFC 6749 5.2: error codes are printable ASCII without '"' or '\'.
_ERROR_CODE = re.compile(r"^[\x20\x21\x23-\x5b\x5d-\x7e]{1,64}$")


class LoginError(Exception):
    """A sign-in that didn't work. ``status`` is the HTTP answer, ``outcome`` the metric
    label, and ``counted`` whether it counts against the client address as a failed
    attempt (as a bad API key does)."""

    def __init__(self, status: int, outcome: str, message: str, *, counted: bool) -> None:
        super().__init__(message)
        self.status = status
        self.outcome = outcome
        self.counted = counted


@dataclass(frozen=True)
class LoginConfig:
    client_id: str
    scope: str = "openid email profile"
    token: TokenKind = "id_token"
    client_secret: str | None = None
    redirect_url: str | None = None

    def check(self, oidc: OidcConfig) -> None:
        """Raise :class:`OidcConfigError` unless tokens from this flow would be accepted."""
        if not self.client_id.strip():
            raise OidcConfigError("SENTINEL_TRIAGE_OIDC_CLIENT_ID is empty")
        if "openid" not in self.scope.split():
            raise OidcConfigError(
                "SENTINEL_TRIAGE_OIDC_SCOPES must include 'openid': without it the provider "
                "doesn't run OpenID Connect and names nobody"
            )
        if self.token == "id_token" and self.client_id not in oidc.audiences:
            raise OidcConfigError(
                f"an ID token is issued for the client, so add {self.client_id!r} to "
                "SENTINEL_OIDC_AUDIENCE (or set SENTINEL_TRIAGE_OIDC_TOKEN=access_token if "
                "the provider issues access tokens for this API)"
            )
        if self.redirect_url:
            _check_url(self.redirect_url, "SENTINEL_TRIAGE_OIDC_REDIRECT_URL")


@dataclass(frozen=True, slots=True)
class Endpoints:
    authorization: str
    token: str
    revocation: str | None = None


@dataclass(frozen=True, slots=True)
class SignedIn:
    """A checked token. ``refresh_token`` is what the provider gave to get the next one
    (None if it gave none), and ``nonce`` the ID token's nonce claim, if it had one."""

    token: str
    identity: Identity
    refresh_token: str | None = field(default=None, repr=False)
    nonce: str | None = None


def _client_auth(client_id: str, secret: str) -> str:
    """HTTP Basic credentials as RFC 6749 2.3.1 says: each part form-encoded first."""
    pair = f"{quote(client_id, safe='')}:{quote(secret, safe='')}".encode()
    return "Basic " + base64.b64encode(pair).decode("ascii")


def _refusal(document: object) -> str:
    """The provider's error, as text that can be shown (its description is the provider's
    words, so it is cut short and kept to one printable line)."""
    found = document if isinstance(document, dict) else {}
    code = found.get("error")
    if not isinstance(code, str) or not _ERROR_CODE.fullmatch(code):
        return "no reason given"
    description = found.get("error_description")
    if isinstance(description, str) and description.strip():
        text = " ".join(description.split())[:MAX_DESCRIPTION]
        if text.isprintable():
            return f"{code}: {text}"
    return code


def _with_a_role(signed_in: SignedIn) -> SignedIn:
    """``signed_in``, unless the person's groups give them no role here."""
    if not signed_in.identity.grants:
        raise LoginError(
            403,
            "no_role",
            f"signed in as {signed_in.identity.actor!r}, but your groups give no role here",
            counted=False,
        )
    return signed_in


class LoginClient:
    """The provider's endpoints (cached like its keys) and the code exchange."""

    def __init__(
        self,
        config: LoginConfig,
        verifier: TokenVerifier,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._issuer = verifier.config.issuer
        self._verifier = verifier
        self._clock = clock
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=HTTP_TIMEOUT,
            follow_redirects=False,
            headers={"accept": "application/json"},
        )
        self._lock = asyncio.Lock()
        self._endpoints: Endpoints | None = None
        self._fetched_at: float | None = None
        self._attempted_at: float | None = None
        self._problem = ""

    @property
    def verifier(self) -> TokenVerifier:
        """How tokens from this flow are checked: as the API checks them."""
        return self._verifier

    async def aclose(self) -> None:
        await self._client.aclose()

    async def endpoints(self) -> Endpoints:
        """The authorization and token endpoints from the discovery document, fetched at
        most once per cooldown; the last good answer is kept while the provider is down.
        Raises :class:`ProviderUnavailableError` if there has never been one."""
        async with self._lock:
            now = self._clock()
            fresh = self._fetched_at is not None and now - self._fetched_at < KEYS_TTL
            waiting = self._attempted_at is not None and now - self._attempted_at < REFRESH_COOLDOWN
            if not fresh and not waiting:
                self._attempted_at = now
                try:
                    found = await discover(self._client, self._issuer)
                    self._endpoints = Endpoints(
                        provider_url(found, "authorization_endpoint"),
                        provider_url(found, "token_endpoint"),
                        # Optional (RFC 7009 / RFC 8414): without it, ending a session
                        # forgets the refresh token here but can't revoke it there.
                        provider_url(found, "revocation_endpoint")
                        if found.get("revocation_endpoint") is not None
                        else None,
                    )
                except _ProviderError as exc:
                    self._problem = str(exc)
                else:
                    self._fetched_at = now
            if self._endpoints is None:
                raise ProviderUnavailableError(self._problem)
            return self._endpoints

    async def exchange(
        self, code: str, code_verifier: str, redirect_uri: str, nonce: str | None
    ) -> SignedIn:
        """Trade an authorization code for the configured token, checked as the API checks
        it. Raises :class:`LoginError`, or :class:`ProviderUnavailableError`."""
        if self.config.token == "id_token" and not nonce:
            raise LoginError(422, "malformed", "a nonce is required", counted=True)
        signed_in = await self._grant(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
            "sign-in",
        )
        if self.config.token == "id_token":
            sent = signed_in.nonce
            if sent is None or not hmac.compare_digest(sent.encode(), (nonce or "").encode()):
                raise LoginError(
                    400,
                    "nonce",
                    "the sign-in doesn't match the one this tab started (nonce); start again",
                    counted=True,
                )
        return _with_a_role(signed_in)

    async def refresh(self, refresh_token: str) -> SignedIn:
        """Trade a refresh token for a new token of the configured kind (RFC 6749 6),
        checked as at sign-in. The answer's ``refresh_token`` is the one to use next time:
        a provider that rotates them sends a new one, and otherwise it is None (keep the
        old one). Whether the person is still the same one, and an ID token's nonce still
        the sign-in's (OIDC Core 12.2), is for the caller to check: it knows both.
        Raises :class:`LoginError` (``refused`` when the provider no longer honours the
        token), or :class:`ProviderUnavailableError`."""
        signed_in = await self._grant(
            {"grant_type": "refresh_token", "refresh_token": refresh_token}, "renewal"
        )
        return _with_a_role(signed_in)

    async def revoke(self, refresh_token: str) -> bool:
        """Ask the provider to revoke a refresh token (RFC 7009), so it is no good even to
        someone who copied it. False if the provider names no revocation endpoint or
        doesn't confirm; a failure here never stops a sign-out."""
        try:
            endpoint = (await self.endpoints()).revocation
        except ProviderUnavailableError:
            return False
        if endpoint is None:
            return False
        form = {"token": refresh_token, "token_type_hint": "refresh_token"}
        headers = self._authenticate(form)
        try:
            status, _ = await self._post(endpoint, form, headers)
        except ProviderUnavailableError:
            return False
        return bool(status == httpx.codes.OK)

    def _authenticate(self, form: dict[str, str]) -> dict[str, str]:
        """The request's headers, with the client's credentials in them (a confidential
        client) or its id in ``form`` (a public one)."""
        headers: dict[str, str] = {"content-type": "application/x-www-form-urlencoded"}
        if self.config.client_secret:
            headers["authorization"] = _client_auth(
                self.config.client_id, self.config.client_secret
            )
        else:
            form["client_id"] = self.config.client_id
        return headers

    async def _grant(self, form: dict[str, str], what: str) -> SignedIn:
        """Post a grant to the token endpoint and check the token that comes back."""
        endpoint = (await self.endpoints()).token
        headers = self._authenticate(form)
        status, document = await self._post(endpoint, form, headers)
        if status != httpx.codes.OK:
            # 400 and 401 are the provider refusing this grant (an expired, reused or
            # revoked code or refresh token, a wrong verifier); anything else is the
            # provider failing.
            if status in (400, 401):
                raise LoginError(
                    400,
                    "refused",
                    f"the identity provider refused the {what} ({_refusal(document)})",
                    counted=True,
                )
            raise ProviderUnavailableError(f"{endpoint} answered {status}")
        found = document if isinstance(document, dict) else {}
        token = found.get(self.config.token)
        if not isinstance(token, str) or not token:
            raise LoginError(
                502,
                "rejected",
                f"the identity provider's answer has no {self.config.token}",
                counted=False,
            )
        try:
            identity = await self._verifier.verify(token)
        except AuthError as exc:
            raise LoginError(
                400,
                "rejected",
                f"the identity provider's token wouldn't be accepted: {exc}",
                counted=False,
            ) from None
        nonce: str | None = None
        if self.config.token == "id_token":
            # The signature was checked above, so the payload can be read as is.
            claims = jwt.decode(token, options={"verify_signature": False})
            sent = claims.get("nonce")
            nonce = sent if isinstance(sent, str) else None
        renewal = found.get("refresh_token")
        return SignedIn(
            token,
            identity,
            refresh_token=renewal if isinstance(renewal, str) and renewal else None,
            nonce=nonce,
        )

    async def _post(
        self, url: str, form: dict[str, str], headers: dict[str, str]
    ) -> tuple[int, Any]:
        try:
            async with (
                asyncio.timeout(HTTP_TIMEOUT),
                self._client.stream("POST", url, data=form, headers=headers) as response,
            ):
                body = await read_capped(response, url)
                status = response.status_code
        except (httpx.HTTPError, TimeoutError) as exc:
            raise ProviderUnavailableError(f"{url}: {type(exc).__name__}") from exc
        except _ProviderError as exc:
            raise ProviderUnavailableError(str(exc)) from exc
        try:
            return status, json.loads(body)
        except (ValueError, RecursionError):
            return status, None


__all__ = [
    "VERIFIER",
    "LoginClient",
    "LoginConfig",
    "LoginError",
    "SignedIn",
]
