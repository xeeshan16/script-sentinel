"""Who is calling the REST API: API keys (:mod:`script_sentinel.auth`) and people's tokens
(:mod:`script_sentinel.oidc`, with ``SENTINEL_OIDC_ISSUER``).

Every ``/v1`` endpoint declares the role it needs by taking a :data:`Reader`,
:data:`Operator` or :data:`Admin` parameter; the CSP report collector is the one public
endpoint, since browsers post to it. ``tests/test_api_auth.py`` walks the routes to keep
it that way.

Keys are checked in their own short transaction, so noting ``last_used_at`` never depends
on whether the request's own transaction commits.

Failed attempts (a malformed, unknown, revoked or expired key) are counted per client
address (see :class:`~script_sentinel.ratelimit.FailureThrottle`, or
:class:`~script_sentinel.limitstore.SharedFailureThrottle` with
``SENTINEL_LIMIT_STORE=database``). Once an address has used up
``SENTINEL_AUTH_FAILURE_BURST``, its requests get ``429`` with ``Retry-After`` before any
key is looked up, so a flood of guesses costs no database queries. A request
without any key is refused but not counted: that is a misconfigured client, not a guess.

A site-scoped key (``sentinel keys create --site``) reaches:

* the ``/v1/sites/{name}/…`` endpoints of its sites; another site's answer ``404`` as if
  it didn't exist, so a key can't learn which sites there are;
* the endpoints in :data:`SITE_FILTERED`, which span sites or name an object by id: their
  handlers show it only its sites (``Principal.reaches`` / ``Principal.check``);
* nothing else: an endpoint that spans every site (creating sites, webhooks, deliveries,
  the ingest status) answers ``403``.

People's roles come from their groups and can differ per site, so a token is judged per
request: it reaches the sites where the person holds the role the endpoint needs. A site
they can read but not change answers ``403``; one they can't read, ``404``. A refused token
counts as a failed attempt only if its signature doesn't hold.
"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from opentelemetry import trace

from script_sentinel import auth
from script_sentinel.config import Settings
from script_sentinel.db.models import ApiKeyRole
from script_sentinel.metrics import AUTH_FAILURES
from script_sentinel.oidc import (
    Identity,
    ProviderUnavailableError,
    TokenVerifier,
    describe_grants,
    looks_like_jwt,
)
from script_sentinel.ratelimit import AttemptThrottle, retry_after
from script_sentinel.sites import NotFoundError

# (method, route) pairs a site-scoped key may call outside /v1/sites/{name}: each handler
# filters what it returns, or checks the site of the object it was asked for.
SITE_FILTERED = frozenset(
    {
        ("GET", "/v1/sites"),
        ("GET", "/v1/schedules"),
        ("GET", "/v1/alerts"),
        ("GET", "/v1/whoami"),
        ("GET", "/v1/scans/{scan_id}"),
        ("GET", "/v1/findings/{finding_id}"),
        ("POST", "/v1/findings/{finding_id}/acknowledge"),
        ("POST", "/v1/findings/{finding_id}/resolve"),
        ("POST", "/v1/findings/{finding_id}/reopen"),
        ("POST", "/v1/findings/{finding_id}/explain"),
    }
)
SITE_ROUTES = "/v1/sites/{name}"


@dataclass(frozen=True, slots=True)
class Principal:
    """Who is calling. ``name`` is None when authentication is off; ``sites`` is None for
    a caller that reaches every site, otherwise the names of the sites it reaches with
    ``role``. ``readable`` is the same for what a person may read (a key's one role covers
    all its sites, so there it is ``sites``).

    ``grants`` is everything the caller holds, as ``(role, site)`` pairs (site None: every
    site), whatever the endpoint needed; ``expires_at`` is when the key or token stops
    working. Both are for ``GET /v1/whoami``, so a client can show what it may do."""

    name: str | None
    role: ApiKeyRole
    sites: frozenset[str] | None = None
    readable: frozenset[str] | None = None
    person: bool = False
    grants: tuple[tuple[ApiKeyRole, str | None], ...] = ((ApiKeyRole.ADMIN, None),)
    expires_at: datetime | None = None

    def reaches(self, site: str) -> bool:
        return self.sites is None or site in self.sites

    def describe(self) -> str:
        return f"{self.name!r}" if self.person else f"the API key {self.name!r}"

    def check(self, site: str, missing: str) -> None:
        """Raise ``NotFoundError(missing)`` unless the caller reaches ``site``: an object in
        another site looks exactly like one that doesn't exist. A person who may read the
        site already knows it does, so they are told which role they lack."""
        if self.reaches(site):
            return
        AUTH_FAILURES.labels("forbidden").inc()
        if self.person and (self.readable is None or site in self.readable):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"{self.name!r} doesn't have the {self.role.value} role on site {site!r}",
            )
        raise NotFoundError(missing)

    def actor(self, claimed: str | None) -> str:
        """The actor to record for a change.

        With a key it is the key's name, with a token the person; a request may repeat it
        but not name someone else. With authentication off the request has to name one.
        """
        if self.name is None:
            if not claimed:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "actor is required when SENTINEL_AUTH_MODE is off",
                )
            return claimed
        if claimed is not None and claimed != self.name:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"the actor is {'you' if self.person else "the API key's name"} "
                f"({self.name!r}); leave actor out or send the same name",
            )
        return self.name


def _refuse(reason: str, message: str) -> HTTPException:
    AUTH_FAILURES.labels(reason).inc()
    challenge = "Bearer" if reason == "missing" else 'Bearer error="invalid_token"'
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, message, headers={"WWW-Authenticate": challenge}
    )


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization")
    if not header:
        wanted = "an API key" if request.app.state.oidc is None else "an API key or a token"
        raise _refuse("missing", f"this endpoint needs {wanted}: 'Authorization: Bearer <key>'")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise auth.AuthError("malformed", "use 'Authorization: Bearer <key>'")
    return token.strip()


def client_address(request: Request) -> str:
    """The address failures are counted against (the proxy's, unless uvicorn trusts it)."""
    return request.client.host if request.client else "unknown"


async def _throttled(throttle: AttemptThrottle, address: str) -> HTTPException | None:
    wait = await throttle.wait(address)
    if not wait:
        return None
    AUTH_FAILURES.labels("throttled").inc()
    return HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "too many failed API key attempts from this address; try again later",
        headers={"Retry-After": retry_after(wait)},
    )


# Declares the scheme in the OpenAPI document (the docs get an "Authorize" button); the
# header itself is read by _bearer, which tells a missing header from a malformed one.
_SCHEME_HELP = (
    "An API key from `sentinel keys create`, or (with SENTINEL_OIDC_ISSUER) a token from "
    "your identity provider."
)
_SCHEME = HTTPBearer(auto_error=False, description=_SCHEME_HELP)
_Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(_SCHEME)]


def _check_scope(request: Request, who: Principal) -> None:
    route = request.scope.get("route")
    template = getattr(route, "path", "")
    if template == SITE_ROUTES or template.startswith(SITE_ROUTES + "/"):
        site = str(request.path_params.get("name", ""))
        who.check(site, f"site {site!r} not found")
    elif (request.method, template) not in SITE_FILTERED:
        AUTH_FAILURES.labels("forbidden").inc()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{who.describe()} is limited to some sites; this endpoint covers every "
            f"site and needs {'a role on all of them' if who.person else "a key that isn't"}",
        )


async def _key(request: Request, token: str, needed: ApiKeyRole) -> Principal:
    async with request.app.state.sessionmaker() as session, session.begin():
        key = await auth.authenticate(session, token)
        name, role, expires_at = key.name, key.role, key.expires_at
        sites = await auth.key_sites(session, key)
    if not auth.allows(role, needed):
        AUTH_FAILURES.labels("forbidden").inc()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"the API key {name!r} has the {role.value} role; this needs {needed.value}",
        )
    grants: tuple[tuple[ApiKeyRole, str | None], ...] = (
        ((role, None),) if sites is None else tuple((role, site) for site in sorted(sites))
    )
    return Principal(name, role, sites, readable=sites, grants=grants, expires_at=expires_at)


def _person(identity: Identity, needed: ApiKeyRole) -> Principal:
    sites = identity.sites(needed)
    readable = identity.sites(ApiKeyRole.READER)
    if sites is not None and not sites:
        AUTH_FAILURES.labels("forbidden").inc()
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{identity.actor!r} has these roles: {describe_grants(identity.grants)}; "
            f"this needs {needed.value}",
        )
    return Principal(
        identity.actor,
        needed,
        sites,
        readable=readable,
        person=True,
        grants=tuple((g.role, g.site) for g in identity.grants),
        expires_at=datetime.fromtimestamp(identity.expires_at, UTC),
    )


async def _authenticate(request: Request, needed: ApiKeyRole) -> Principal:
    token = _bearer(request)
    verifier: TokenVerifier | None = request.app.state.oidc
    if verifier is None or token.startswith(auth.TOKEN_PREFIX) or not looks_like_jwt(token):
        return await _key(request, token, needed)
    try:
        return _person(await verifier.verify(token), needed)
    except ProviderUnavailableError as exc:
        AUTH_FAILURES.labels("unavailable").inc()
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "the identity provider can't be reached to check this token; try again later",
            headers={"Retry-After": retry_after(exc.retry_after)},
        ) from exc


def require(
    needed: ApiKeyRole,
) -> Callable[[Request, HTTPAuthorizationCredentials | None], Coroutine[Any, Any, Principal]]:
    async def dependency(request: Request, _scheme: _Credentials) -> Principal:
        settings: Settings = request.app.state.settings
        if settings.auth_mode == "off":
            return Principal(None, ApiKeyRole.ADMIN)
        throttle: AttemptThrottle | None = request.app.state.auth_throttle
        address = client_address(request)
        if throttle is not None and (refused := await _throttled(throttle, address)) is not None:
            raise refused
        try:
            principal = await _authenticate(request, needed)
        except auth.AuthError as exc:
            if throttle is not None and exc.counted:
                await throttle.fail(address)
            raise _refuse(exc.reason, str(exc)) from exc
        if principal.sites is not None:
            _check_scope(request, principal)
        trace.get_current_span().set_attribute("enduser.id", principal.name or "")
        return principal

    dependency.__name__ = f"require_{needed.value}"
    return dependency


Reader = Annotated[Principal, Depends(require(ApiKeyRole.READER))]
Operator = Annotated[Principal, Depends(require(ApiKeyRole.OPERATOR))]
Admin = Annotated[Principal, Depends(require(ApiKeyRole.ADMIN))]
