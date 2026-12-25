"""Signing people in with an OpenID Connect provider's tokens.

API keys suit machines. A person who approves a script should appear in the audit trail as
themselves, and lose access when the identity provider (IdP) says so, not when somebody
remembers to revoke a key. With ``SENTINEL_OIDC_ISSUER`` set, the API also accepts JWTs
that issuer signed, sent the same way as a key (``Authorization: Bearer <token>``).

This is the resource server's half only: the service checks tokens, it doesn't run a
login flow. A proxy such as oauth2-proxy, the IdP's own CLI or a device flow gets the
token.

**Checking a token** (:class:`TokenVerifier`). The signature algorithm has to be an
asymmetric one from :data:`ALGORITHMS` and fit the key's type, so a token can't pick
``none`` or use a public key as an HMAC secret. ``iss`` has to be the configured issuer,
``aud`` one of the configured audiences, and ``exp`` in the future. A ``typ`` that names
another kind of JWT (a logout token, say) is refused.

**Keys** (:class:`KeySet`) come from the issuer's discovery document, or from
``SENTINEL_OIDC_JWKS_URL``. They are cached, and fetched again when a token names a key
that isn't there (a rotation), but never more than once per :data:`REFRESH_COOLDOWN`:
anyone can send tokens naming made-up keys, and that mustn't become a flood of requests to
the IdP. If the IdP is down, the cached keys stay in use for up to :data:`MAX_STALE`; then,
or if none were ever fetched, sign-in answers 503 while API keys keep working.

**Roles** come from a claim (``groups`` by default) through ``SENTINEL_OIDC_ROLE_MAP``:
``admin=sec-admins; reader=engineering; operator@shop=shop-team``. A person holds every
role their groups map to, on every site or only on the named one. Nobody gets a role just
by having an account.

**The actor** is ``oidc:`` and a claim (``email`` by default). API key names can't contain
a colon, so neither can pass for the other in the audit trail.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from jwt import PyJWK

from script_sentinel.auth import AuthError, allows
from script_sentinel.db.models import ApiKeyRole
from script_sentinel.sites import SITE_NAME_PATTERN

logger = logging.getLogger(__name__)

# What each signature algorithm needs of the key: its type and, for curves, which one.
ALGORITHMS: dict[str, tuple[str, str | None]] = {
    "RS256": ("RSA", None),
    "RS384": ("RSA", None),
    "RS512": ("RSA", None),
    "PS256": ("RSA", None),
    "PS384": ("RSA", None),
    "PS512": ("RSA", None),
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "ES512": ("EC", "P-521"),
    "EdDSA": ("OKP", "Ed25519"),
}
MIN_RSA_BITS = 2048
# RFC 9068 access tokens say at+jwt; ID tokens say JWT or nothing.
TOKEN_TYPES = frozenset({"", "jwt", "at+jwt", "application/at+jwt"})

ACTOR_PREFIX = "oidc:"
MAX_ACTOR_LENGTH = 128  # the audit trail's column
MAX_TOKEN_LENGTH = 16 * 1024
MAX_DOCUMENT_BYTES = 512 * 1024

LEEWAY_SECONDS = 30  # clock drift between the IdP and this host
KEYS_TTL = 300.0  # also how long a key the IdP withdrew may stay trusted
REFRESH_COOLDOWN = 30.0
MAX_STALE = 3600.0
HTTP_TIMEOUT = 5.0


class OidcConfigError(Exception):
    """The OIDC settings don't make sense. The API refuses to start."""


class ProviderUnavailableError(Exception):
    """The issuer's keys can't be fetched, so no token can be checked (not the caller's
    fault: 503)."""

    retry_after = REFRESH_COOLDOWN


class _ProviderError(Exception):
    """One fetch from the issuer failed."""


# --- roles --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Grant:
    """One entry of the role map: ``value`` in the claim gives ``role``, on ``site`` or
    (None) on every site."""

    role: ApiKeyRole
    value: str
    site: str | None = None

    def __str__(self) -> str:
        return f"{self.role.value}{f'@{self.site}' if self.site else ''}"


def parse_role_map(text: str) -> tuple[Grant, ...]:
    """Parse ``ROLE[@SITE]=VALUE`` entries separated by semicolons or newlines.

    Only the first ``=`` separates, so a value can be an LDAP name
    (``admin=cn=sec-admins,ou=groups``).
    """
    grants: list[Grant] = []
    for raw in re.split(r"[;\n]", text):
        entry = raw.strip()
        if not entry:
            continue
        target, equals, value = (part.strip() for part in entry.partition("="))
        role_name, at, site = (part.strip() for part in target.partition("@"))
        if not equals or not value:
            raise OidcConfigError(f"role map entry {entry!r}: expected ROLE=VALUE")
        try:
            role = ApiKeyRole(role_name)
        except ValueError:
            known = ", ".join(r.value for r in ApiKeyRole)
            raise OidcConfigError(
                f"role map entry {entry!r}: unknown role {role_name!r} (one of {known})"
            ) from None
        if at and not SITE_NAME_PATTERN.fullmatch(site):
            raise OidcConfigError(f"role map entry {entry!r}: {site!r} is not a site name")
        grant = Grant(role, value, site or None)
        if grant not in grants:
            grants.append(grant)
    return tuple(grants)


@dataclass(frozen=True, slots=True)
class Identity:
    """A signed-in person: the audit trail's actor, and what their groups grant them."""

    actor: str
    subject: str
    grants: tuple[Grant, ...]
    expires_at: int

    def sites(self, needed: ApiKeyRole) -> frozenset[str] | None:
        """Where this person holds ``needed`` or more: None for every site, otherwise the
        sites' names (none at all if the role isn't granted anywhere)."""
        fitting = [g for g in self.grants if allows(g.role, needed)]
        if any(g.site is None for g in fitting):
            return None
        return frozenset(g.site for g in fitting if g.site is not None)


def claim(claims: Mapping[str, Any], name: str) -> Any:
    """The claim called ``name``, or the one a dotted path leads to.

    The exact name goes first, because namespaced claims (``https://example.com/roles``)
    contain dots themselves; ``realm_access.roles`` (Keycloak) is a path.
    """
    if name in claims:
        return claims[name]
    value: Any = claims
    for part in name.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return None
        value = value[part]
    return value


def claim_values(value: Any) -> frozenset[str]:
    """A claim's strings: a list of them, or a single one."""
    if isinstance(value, str):
        return frozenset({value})
    if isinstance(value, list):
        return frozenset(v for v in value if isinstance(v, str))
    return frozenset()


# --- keys ---------------------------------------------------------------------------------


def _check_url(url: str, what: str) -> str:
    """``url`` if keys may be fetched from it: HTTPS, or HTTP on this machine (trials)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        host = None
    if not host:
        raise OidcConfigError(f"{what} {url!r} is not a URL")
    if parts.scheme != "https" and not (
        parts.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}
    ):
        raise OidcConfigError(f"{what} {url!r} must use https (http only works for localhost)")
    if parts.username is not None or parts.query or parts.fragment:
        raise OidcConfigError(f"{what} must not contain credentials, a query or a fragment")
    return url


async def read_capped(response: httpx.Response, url: str) -> bytes:
    """The body of a streamed response, refusing one over :data:`MAX_DOCUMENT_BYTES`."""
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body += chunk
        if len(body) > MAX_DOCUMENT_BYTES:
            raise _ProviderError(f"{url} is over {MAX_DOCUMENT_BYTES} bytes")
    return bytes(body)


async def fetch_json(client: httpx.AsyncClient, url: str) -> Any:
    """GET a JSON document from the issuer, within :data:`HTTP_TIMEOUT` and the size cap."""
    try:
        async with asyncio.timeout(HTTP_TIMEOUT), client.stream("GET", url) as response:
            if response.status_code != httpx.codes.OK:
                raise _ProviderError(f"{url} answered {response.status_code}")
            body = await read_capped(response, url)
    except (httpx.HTTPError, TimeoutError) as exc:
        raise _ProviderError(f"{url}: {type(exc).__name__}") from exc
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise _ProviderError(f"{url} is not JSON") from None


async def discover(client: httpx.AsyncClient, issuer: str) -> dict[str, Any]:
    """The issuer's discovery document (OpenID Connect Discovery 1.0)."""
    document = await fetch_json(client, issuer.rstrip("/") + "/.well-known/openid-configuration")
    found: dict[str, Any] = document if isinstance(document, dict) else {}
    # Discovery 4.3: it must be the issuer that was asked for.
    if found.get("issuer") != issuer:
        raise _ProviderError(
            f"the discovery document is for issuer {found.get('issuer')!r}, not {issuer!r}"
        )
    return found


def provider_url(document: Mapping[str, Any], name: str) -> str:
    """The URL ``name`` in a discovery document, if it may be used (see :func:`_check_url`)."""
    try:
        return _check_url(str(document.get(name)), f"the issuer's {name}")
    except OidcConfigError as exc:
        raise _ProviderError(str(exc)) from None


@dataclass(frozen=True, slots=True)
class _Key:
    kid: str | None
    data: dict[str, Any]

    def fits(self, algorithm: str) -> bool:
        kty, curve = ALGORITHMS[algorithm]
        return (
            self.data["kty"] == kty
            and (curve is None or self.data.get("crv") == curve)
            and self.data.get("alg") in (None, algorithm)
        )


def _usable_keys(document: object) -> list[_Key]:
    """The signature keys in a JWKS. The rest are skipped, since a provider may publish
    keys for other purposes or of types added later."""
    entries = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise _ProviderError("the key document has no 'keys' list")
    keys: list[_Key] = []
    for data in entries:
        if not isinstance(data, dict) or data.get("use", "sig") != "sig":
            continue
        kid = data.get("kid")
        key = _Key(kid if isinstance(kid, str) else None, data)
        algorithm = next((a for a in ALGORITHMS if "kty" in data and key.fits(a)), None)
        if algorithm is None:
            continue
        if "d" in data:
            logger.warning("oidc: ignoring key %r: the issuer published its private half", kid)
            continue
        try:
            material = PyJWK(data, algorithm).key
        except (jwt.PyJWTError, TypeError, ValueError):
            logger.warning("oidc: ignoring key %r: it can't be read", kid)
            continue
        if data["kty"] == "RSA" and material.key_size < MIN_RSA_BITS:
            logger.warning("oidc: ignoring key %r: RSA under %d bits", kid, MIN_RSA_BITS)
            continue
        keys.append(key)
    if not keys:
        raise _ProviderError("the issuer publishes no usable signature key")
    return keys


class KeySet:
    """The issuer's signature keys, cached (see the module's notes on refreshing)."""

    def __init__(
        self,
        issuer: str,
        client: httpx.AsyncClient,
        *,
        jwks_url: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._issuer = issuer
        self._client = client
        self._configured_url = jwks_url
        self._clock = clock
        self._lock = asyncio.Lock()
        self._keys: list[_Key] = []
        self._fetched_at: float | None = None
        self._attempted_at: float | None = None
        self._problem = ""

    async def _get(self, url: str) -> Any:
        return await fetch_json(self._client, url)

    async def _jwks_url(self) -> str:
        if self._configured_url:
            return self._configured_url
        found = await discover(self._client, self._issuer)
        return provider_url(found, "jwks_uri")

    async def _refresh(self) -> None:
        """Fetch the keys, unless that was tried within the cooldown (also by a request
        this one waited for). Failing keeps the old keys."""
        async with self._lock:
            now = self._clock()
            if self._attempted_at is not None and now - self._attempted_at < REFRESH_COOLDOWN:
                return
            self._attempted_at = now
            try:
                self._keys = _usable_keys(await self._get(await self._jwks_url()))
            except _ProviderError as exc:
                self._problem = str(exc)
                logger.warning("oidc: can't fetch the issuer's keys: %s", exc)
            else:
                self._fetched_at = now

    def _age(self) -> float:
        if self._fetched_at is None:
            return float("inf")
        return self._clock() - self._fetched_at

    def _pick(self, kid: str | None, algorithm: str) -> _Key | None:
        fitting = [k for k in self._keys if k.fits(algorithm)]
        if kid is not None:
            return next((k for k in fitting if k.kid == kid), None)
        # Without a key id there is only an answer when one key could have signed it.
        return fitting[0] if len(fitting) == 1 else None

    async def find(self, kid: str | None, algorithm: str) -> PyJWK | None:
        """The key a token with this header was signed with, or None if the issuer doesn't
        publish one. Raises :class:`ProviderUnavailableError` without usable keys."""
        if self._age() >= KEYS_TTL:
            await self._refresh()
            if self._age() >= MAX_STALE:
                raise ProviderUnavailableError(self._problem)
        key = self._pick(kid, algorithm)
        if key is None:
            await self._refresh()
            key = self._pick(kid, algorithm)
        return PyJWK(key.data, algorithm) if key is not None else None

    async def describe(self) -> list[dict[str, Any]]:
        """The usable keys' public facts (for ``sentinel oidc check``)."""
        await self._refresh()
        if not self._keys:
            raise ProviderUnavailableError(self._problem)
        return [
            {"kid": k.kid, "kty": k.data["kty"], "alg": k.data.get("alg"), "crv": k.data.get("crv")}
            for k in self._keys
        ]


# --- tokens -------------------------------------------------------------------------------


def looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2


def _refused(reason: str, message: str) -> AuthError:
    """A refusal of a token whose signature held: its sender has an account, so it isn't
    counted as a guess (an expired token in an open tab mustn't lock out an office)."""
    return AuthError(reason, message, counted=False)


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    audiences: tuple[str, ...]
    grants: tuple[Grant, ...]
    role_claim: str = "groups"
    actor_claim: str = "email"
    jwks_url: str | None = None

    def __post_init__(self) -> None:
        _check_url(self.issuer, "SENTINEL_OIDC_ISSUER")
        if self.jwks_url:
            _check_url(self.jwks_url, "SENTINEL_OIDC_JWKS_URL")
        if not self.audiences:
            raise OidcConfigError(
                "SENTINEL_OIDC_AUDIENCE is required: without it a token the issuer made for "
                "any other application would be accepted"
            )
        if not self.grants:
            raise OidcConfigError(
                "SENTINEL_OIDC_ROLE_MAP is required: without it nobody who signs in has a role"
            )


@dataclass
class TokenVerifier:
    """Turns a bearer token into an :class:`Identity`, or raises :class:`AuthError`."""

    config: OidcConfig
    transport: httpx.AsyncBaseTransport | None = None
    clock: Callable[[], float] = time.monotonic
    keys: KeySet = field(init=False)

    def __post_init__(self) -> None:
        self._client = httpx.AsyncClient(
            transport=self.transport,
            timeout=HTTP_TIMEOUT,
            follow_redirects=False,
            headers={"accept": "application/json"},
        )
        self.keys = KeySet(
            self.config.issuer, self._client, jwks_url=self.config.jwks_url, clock=self.clock
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def verify(self, token: str) -> Identity:
        claims = await self._claims(token)
        return Identity(
            actor=self._actor(claims),
            subject=claims["sub"],
            grants=self._grants(claims),
            expires_at=int(claims["exp"]),
        )

    async def _claims(self, token: str) -> dict[str, Any]:
        if len(token) > MAX_TOKEN_LENGTH:
            raise AuthError("malformed", "the token is too long")
        try:
            unverified = jwt.decode_complete(token, options={"verify_signature": False})
        except (jwt.PyJWTError, RecursionError):
            raise AuthError("malformed", "the token is malformed") from None
        header = unverified["header"]
        algorithm, kid, kind = header.get("alg"), header.get("kid"), header.get("typ", "")
        if not isinstance(algorithm, str) or algorithm not in ALGORITHMS:
            raise AuthError("malformed", "the token's signature algorithm is not accepted")
        if not isinstance(kind, str) or kind.lower() not in TOKEN_TYPES:
            raise AuthError("malformed", "this is not an ID token or an access token")
        # Checked again below; here it keeps another issuer's tokens from causing a refresh.
        if unverified["payload"].get("iss") != self.config.issuer:
            raise AuthError("unknown", "the token is from another issuer")
        key = await self.keys.find(kid, algorithm)
        if key is None:
            raise AuthError("unknown", "the token is signed with a key its issuer doesn't publish")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key.key,
                algorithms=[algorithm],
                issuer=self.config.issuer,
                audience=list(self.config.audiences),
                leeway=LEEWAY_SECONDS,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.InvalidSignatureError:
            raise AuthError("unknown", "the token's signature is not valid") from None
        except jwt.ExpiredSignatureError:
            raise _refused("expired", "the token has expired; sign in again") from None
        except jwt.InvalidAudienceError:
            raise _refused("claims", "the token was issued for another application") from None
        except jwt.MissingRequiredClaimError as exc:
            raise _refused("claims", f"the token has no {exc.claim!r} claim") from None
        except jwt.InvalidTokenError:
            raise _refused("claims", "the token is not valid (yet)") from None
        return claims

    def _actor(self, claims: Mapping[str, Any]) -> str:
        name = self.config.actor_claim
        value = claim(claims, name)
        if not isinstance(value, str) or not value.strip():
            raise _refused(
                "claims",
                f"the token has no {name!r} claim to name you by in the audit trail "
                "(SENTINEL_OIDC_ACTOR_CLAIM)",
            )
        # Providers that let people type their own address say whether it was confirmed.
        if name == "email" and str(claims.get("email_verified", True)).lower() != "true":
            raise _refused("claims", "the token's email address is not verified")
        actor = ACTOR_PREFIX + value.strip()
        if len(actor) > MAX_ACTOR_LENGTH or not actor.isprintable():
            raise _refused("claims", f"the token's {name!r} claim can't be used as a name")
        return actor

    def _grants(self, claims: Mapping[str, Any]) -> tuple[Grant, ...]:
        held = claim_values(claim(claims, self.config.role_claim))
        return tuple(g for g in self.config.grants if g.value in held)


def split_list(text: str) -> tuple[str, ...]:
    """Comma-separated values, without empty ones or repeats."""
    return tuple(dict.fromkeys(v.strip() for v in text.split(",") if v.strip()))


def describe_grants(grants: Iterable[Grant]) -> str:
    return ", ".join(dict.fromkeys(str(g) for g in grants)) or "none"
