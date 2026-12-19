"""Signing in with an identity provider's tokens: the checks, the keys and the roles."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from prometheus_client import REGISTRY
from typer.testing import CliRunner

from script_sentinel import oidc
from script_sentinel.app import create_app
from script_sentinel.auth import AuthError
from script_sentinel.cli import app as cli
from script_sentinel.config import Settings
from script_sentinel.db.models import ApiKeyRole
from script_sentinel.oidc import (
    KEYS_TTL,
    MAX_STALE,
    REFRESH_COOLDOWN,
    Grant,
    OidcConfig,
    OidcConfigError,
    ProviderUnavailableError,
    TokenVerifier,
    parse_role_map,
)
from tests.test_api_auth import _bearer, _failures, _issue
from tests.test_examples import _load

ISSUER = "https://login.example.com/realms/eng"
JWKS = "https://login.example.com/keys"
AUDIENCE = "script-sentinel"
ROLE_MAP = "admin=sec-admins; reader=engineering; operator@shop=shop-team; reader@blog=shop-team"

RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
ED_KEY = ed25519.Ed25519PrivateKey.generate()


def _jwk(key: Any, kid: str | None = None, **extra: Any) -> dict[str, Any]:
    algorithm: Any = {
        rsa.RSAPublicKey: RSAAlgorithm,
        ec.EllipticCurvePublicKey: ECAlgorithm,
        ed25519.Ed25519PublicKey: OKPAlgorithm,
    }[next(t for t in (rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey)
           if isinstance(key.public_key(), t))]  # fmt: skip
    out: dict[str, Any] = {**algorithm.to_jwk(key.public_key(), as_dict=True), **extra}
    # to_jwk sets key_ops, which real providers rarely do.
    out.pop("key_ops", None)
    if kid is not None:
        out["kid"] = kid
    return out


@dataclass
class Provider:
    """A fake identity provider behind an httpx transport."""

    keys: list[dict[str, Any]] = field(
        default_factory=lambda: [_jwk(RSA_KEY, "rsa-1", alg="RS256", use="sig")]
    )
    discovery: Any = field(default_factory=lambda: {"issuer": ISSUER, "jwks_uri": JWKS})
    down: bool = False
    raw: bytes | None = None
    status: int = 200
    requests: list[str] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(str(request.url))
        if self.down:
            raise httpx.ConnectError("refused")
        if self.raw is not None or self.status != 200:
            return httpx.Response(self.status, content=self.raw or b"")
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.discovery)
        return httpx.Response(200, json={"keys": self.keys})

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


def token(
    key: Any = RSA_KEY,
    *,
    kid: str | None = "rsa-1",
    alg: str = "RS256",
    headers: dict[str, Any] | None = None,
    drop: tuple[str, ...] = (),
    **claims: Any,
) -> str:
    now = int(time.time())
    body = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "u-1",
        "iat": now,
        "exp": now + 600,
        "email": "alice@example.com",
        "groups": ["engineering"],
        **claims,
    }
    for name in drop:
        del body[name]
    head = {**({"kid": kid} if kid is not None else {}), **(headers or {})}
    return jwt.encode(body, key, algorithm=alg, headers=head)


def config(**changes: Any) -> OidcConfig:
    values: dict[str, Any] = {
        "issuer": ISSUER,
        "audiences": (AUDIENCE,),
        "grants": parse_role_map(ROLE_MAP),
        **changes,
    }
    return OidcConfig(**values)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def provider() -> Provider:
    return Provider()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
async def verifier(provider: Provider, clock: Clock) -> AsyncIterator[TokenVerifier]:
    made = TokenVerifier(config(), provider.transport, clock)
    yield made
    await made.aclose()


async def _refusal(verifier: TokenVerifier, value: str) -> AuthError:
    with pytest.raises(AuthError) as caught:
        await verifier.verify(value)
    return caught.value


# --- the role map -------------------------------------------------------------------------


def test_the_role_map_takes_semicolons_newlines_and_ldap_names() -> None:
    parsed = parse_role_map(
        "admin = cn=sec-admins,ou=groups ;\n\n operator@shop=shop team\noperator@shop=shop team;"
    )
    assert parsed == (
        Grant(ApiKeyRole.ADMIN, "cn=sec-admins,ou=groups"),
        Grant(ApiKeyRole.OPERATOR, "shop team", "shop"),
    )
    assert [str(g) for g in parsed] == ["admin", "operator@shop"]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("admin", "expected ROLE=VALUE"),
        ("admin=", "expected ROLE=VALUE"),
        ("root=ops", "unknown role 'root' (one of reader, operator, admin)"),
        ("admin@=ops", "'' is not a site name"),
        ("admin@My Shop=ops", "'My Shop' is not a site name"),
    ],
)
def test_bad_role_map_entries_are_named(text: str, problem: str) -> None:
    with pytest.raises(OidcConfigError) as caught:
        parse_role_map(f"reader=eng; {text}")
    assert problem in str(caught.value)


def test_a_person_holds_every_role_their_groups_give() -> None:
    who = oidc.Identity("oidc:a", "1", parse_role_map("reader=x; operator@shop=x; admin@blog=x"), 0)
    assert who.sites(ApiKeyRole.READER) is None
    assert who.sites(ApiKeyRole.OPERATOR) == frozenset({"shop", "blog"})
    assert who.sites(ApiKeyRole.ADMIN) == frozenset({"blog"})
    assert oidc.Identity("oidc:a", "1", (), 0).sites(ApiKeyRole.READER) == frozenset()


def test_claims_are_found_by_name_then_by_path() -> None:
    claims = {"https://x.example/roles": ["a"], "realm_access": {"roles": ["b"]}, "one": "c"}
    assert oidc.claim_values(oidc.claim(claims, "https://x.example/roles")) == {"a"}
    assert oidc.claim_values(oidc.claim(claims, "realm_access.roles")) == {"b"}
    assert oidc.claim_values(oidc.claim(claims, "one")) == {"c"}
    assert oidc.claim(claims, "realm_access.nope") is None
    assert oidc.claim(claims, "one.deeper") is None
    assert oidc.claim_values([1, "a", None]) == {"a"}
    assert oidc.claim_values({"a": 1}) == frozenset()


# --- settings -----------------------------------------------------------------------------


def _settings(**changes: Any) -> Settings:
    values: dict[str, Any] = {
        "auth_mode": "api_key",
        "oidc_issuer": ISSUER,
        "oidc_audience": f"{AUDIENCE}, other,",
        "oidc_role_map": ROLE_MAP,
        **changes,
    }
    return Settings(**values)


def test_settings_build_the_config() -> None:
    made = _settings().oidc_config()
    assert made is not None
    assert (made.issuer, made.audiences) == (ISSUER, (AUDIENCE, "other"))
    assert (made.role_claim, made.actor_claim, made.jwks_url) == ("groups", "email", None)
    # Compose passes unset variables through as empty strings.
    assert _settings(oidc_issuer="", oidc_audience="", oidc_role_map="").oidc_config() is None


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"oidc_audience": " , "}, "SENTINEL_OIDC_AUDIENCE is required"),
        ({"oidc_role_map": ""}, "SENTINEL_OIDC_ROLE_MAP is required"),
        ({"oidc_issuer": ""}, "need SENTINEL_OIDC_ISSUER"),
        ({"auth_mode": "off"}, "SENTINEL_AUTH_MODE=off"),
        ({"oidc_issuer": "http://login.example.com"}, "must use https"),
        ({"oidc_issuer": "login.example.com"}, "is not a URL"),
        ({"oidc_issuer": "https://[login"}, "is not a URL"),
        ({"oidc_issuer": "https://u:p@login.example.com"}, "must not contain credentials"),
        ({"oidc_jwks_url": "ftp://login.example.com/keys"}, "must use https"),
    ],
)
def test_half_configured_settings_stop_the_api(changes: dict[str, str], problem: str) -> None:
    with pytest.raises(OidcConfigError) as caught:
        create_app(_settings(**changes))
    assert problem in str(caught.value)


def test_plain_http_is_allowed_on_this_machine() -> None:
    assert config(issuer="http://127.0.0.1:9400").issuer == "http://127.0.0.1:9400"


# --- tokens -------------------------------------------------------------------------------


async def test_a_good_token_names_a_person_and_their_roles(verifier: TokenVerifier) -> None:
    who = await verifier.verify(token(groups=["engineering", "shop-team", "chess"]))
    assert (who.actor, who.subject) == ("oidc:alice@example.com", "u-1")
    assert [str(g) for g in who.grants] == ["reader", "operator@shop", "reader@blog"]


@pytest.mark.parametrize(
    ("key", "alg", "extra"),
    [
        (RSA_KEY, "RS512", {}),
        (RSA_KEY, "PS256", {}),
        (EC_KEY, "ES256", {"alg": "ES256"}),
        (ED_KEY, "EdDSA", {}),
    ],
)
async def test_the_usual_algorithms_work(
    provider: Provider, verifier: TokenVerifier, key: Any, alg: str, extra: dict[str, str]
) -> None:
    provider.keys = [_jwk(key, "k", **extra)]
    who = await verifier.verify(token(key, kid="k", alg=alg, headers={"typ": "at+jwt"}))
    assert who.actor == "oidc:alice@example.com"


def _forge(header: dict[str, Any], claims: dict[str, Any], secret: bytes | None) -> str:
    def part(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    body = f"{part(json.dumps(header).encode())}.{part(json.dumps(claims).encode())}"
    mac = hmac.new(secret, body.encode(), hashlib.sha256).digest() if secret else b""
    return f"{body}.{part(mac)}"


async def test_a_token_cannot_choose_how_it_is_checked(verifier: TokenVerifier) -> None:
    claims = jwt.decode(token(groups=["sec-admins"]), options={"verify_signature": False})
    public = RSA_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    for header, secret in (
        ({"alg": "none", "kid": "rsa-1"}, None),
        ({"alg": "HS256", "kid": "rsa-1"}, public),  # the public key as an HMAC secret
        ({"alg": ["RS256"], "kid": "rsa-1"}, None),
        ({"kid": "rsa-1"}, None),
    ):
        refusal = await _refusal(verifier, _forge(header, claims, secret))
        assert (refusal.reason, refusal.counted) == ("malformed", True), header
    # Right algorithm, no signature.
    unsigned = _forge({"alg": "RS256", "kid": "rsa-1"}, claims, None)
    assert (await _refusal(verifier, unsigned)).reason == "unknown"


async def test_guesses_count_against_the_address(
    provider: Provider, verifier: TokenVerifier
) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    good = token()
    for bad, reason in (
        (token(other), "unknown"),  # somebody else's key under a published key's id
        (good[:-8] + "AAAAAAAA", "unknown"),
        (token(iss="https://evil.example"), "unknown"),
        (token(headers={"typ": "logout+jwt"}), "malformed"),
        ("a.b.c", "malformed"),
        ("x" * (oidc.MAX_TOKEN_LENGTH + 1), "malformed"),
    ):
        refusal = await _refusal(verifier, bad)
        assert (refusal.reason, refusal.counted) == (reason, True), refusal
    assert len(provider.requests) == 2


async def test_signed_tokens_that_do_not_fit_are_refused_but_not_counted(
    verifier: TokenVerifier,
) -> None:
    now = int(time.time())
    for bad, reason, message in (
        (token(exp=now - 60), "expired", "expired"),
        (token(aud="another-app"), "claims", "another application"),
        (token(drop=("aud",)), "claims", "'aud' claim"),
        (token(drop=("exp",)), "claims", "'exp' claim"),
        (token(drop=("sub",)), "claims", "'sub' claim"),
        (token(nbf=now + 600), "claims", "not valid (yet)"),
        (token(drop=("email",)), "claims", "'email' claim"),
        (token(email=["alice@example.com"]), "claims", "'email' claim"),
        (token(email_verified=False), "claims", "not verified"),
        (token(email_verified="false"), "claims", "not verified"),
        (token(email="a" * 128), "claims", "can't be used as a name"),
        (token(email="alice\u202e@example.com"), "claims", "can't be used as a name"),
    ):
        refusal = await _refusal(verifier, bad)
        assert (refusal.reason, refusal.counted) == (reason, False), refusal
        assert message in str(refusal)
    # Within the leeway for clock drift, and with several audiences.
    assert await verifier.verify(token(exp=now - 5, aud=["x", AUDIENCE], email_verified="true"))


async def test_another_claim_can_name_the_person(provider: Provider) -> None:
    made = TokenVerifier(config(actor_claim="sub", role_claim="realm.roles"), provider.transport)
    who = await made.verify(token(realm={"roles": ["sec-admins"]}, email_verified=False))
    assert who.actor == "oidc:u-1"
    assert who.sites(ApiKeyRole.ADMIN) is None
    await made.aclose()


# --- keys ---------------------------------------------------------------------------------


async def test_keys_are_fetched_once_and_again_after_a_rotation(
    provider: Provider, verifier: TokenVerifier, clock: Clock
) -> None:
    for _ in range(3):
        await verifier.verify(token())
    assert provider.requests == [f"{ISSUER}/.well-known/openid-configuration", JWKS]

    provider.keys = [_jwk(EC_KEY, "ec-2")]
    rotated = token(EC_KEY, kid="ec-2", alg="ES256")
    clock.now += REFRESH_COOLDOWN
    assert await verifier.verify(rotated)
    # The old key was withdrawn along the way.
    assert (await _refusal(verifier, token())).reason == "unknown"


async def test_made_up_key_ids_cannot_flood_the_provider(
    provider: Provider, verifier: TokenVerifier, clock: Clock
) -> None:
    await verifier.verify(token())
    clock.now += REFRESH_COOLDOWN
    for n in range(50):
        assert (await _refusal(verifier, token(kid=f"made-up-{n}"))).reason == "unknown"
    assert len(provider.requests) == 4  # the first fetch and one more


async def test_requests_at_once_share_one_fetch(
    provider: Provider, verifier: TokenVerifier
) -> None:
    people = await asyncio.gather(*(verifier.verify(token(sub=str(n))) for n in range(20)))
    assert {p.subject for p in people} == {str(n) for n in range(20)}
    assert len(provider.requests) == 2


async def test_a_withdrawn_key_stops_working_once_the_cache_expires(
    provider: Provider, verifier: TokenVerifier, clock: Clock
) -> None:
    await verifier.verify(token())
    provider.keys = [_jwk(EC_KEY, "ec-2")]
    clock.now += KEYS_TTL - 1
    assert await verifier.verify(token())
    clock.now += 1
    assert (await _refusal(verifier, token())).reason == "unknown"


async def test_an_outage_uses_the_cached_keys_for_a_while(
    provider: Provider, verifier: TokenVerifier, clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    await verifier.verify(token())
    provider.down = True
    clock.now += KEYS_TTL
    assert await verifier.verify(token())
    assert "can't fetch the issuer's keys" in caplog.text
    asked = len(provider.requests)
    assert await verifier.verify(token())
    assert len(provider.requests) == asked  # not on every request
    clock.now += MAX_STALE
    with pytest.raises(ProviderUnavailableError):
        await verifier.verify(token())
    provider.down = False
    with pytest.raises(ProviderUnavailableError):  # still cooling down
        await verifier.verify(token())
    clock.now += REFRESH_COOLDOWN
    assert await verifier.verify(token())


@pytest.mark.parametrize(
    ("broken", "problem"),
    [
        ({"down": True}, "ConnectError"),
        ({"status": 500}, "answered 500"),
        ({"status": 302}, "answered 302"),
        ({"raw": b"<html>"}, "is not JSON"),
        ({"raw": b"x" * (oidc.MAX_DOCUMENT_BYTES + 1)}, "is over"),
        ({"raw": b"[]"}, "is for issuer None"),
        ({"discovery": {"issuer": "https://evil.example", "jwks_uri": JWKS}}, "evil.example"),
        ({"discovery": {"issuer": ISSUER, "jwks_uri": "http://x.example/k"}}, "must use https"),
        ({"discovery": {"issuer": ISSUER}}, "is not a URL"),
        ({"keys": []}, "no usable signature key"),
        ({"keys": None}, "no 'keys' list"),
    ],
)
async def test_a_broken_provider_is_not_the_callers_fault(
    provider: Provider, verifier: TokenVerifier, broken: dict[str, Any], problem: str
) -> None:
    for name, value in broken.items():
        setattr(provider, name, value)
    with pytest.raises(ProviderUnavailableError) as caught:
        await verifier.verify(token())
    assert problem in str(caught.value)
    with pytest.raises(ProviderUnavailableError):
        await verifier.keys.describe()


async def test_unusable_keys_are_skipped(
    provider: Provider, verifier: TokenVerifier, caplog: pytest.LogCaptureFixture
) -> None:
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    private = RSAAlgorithm.to_jwk(RSA_KEY, as_dict=True)
    provider.keys = [
        "junk",  # type: ignore[list-item]
        {"kid": "no-type"},
        {"kty": "oct", "k": "c2VjcmV0", "kid": "hmac"},
        _jwk(RSA_KEY, "enc", use="enc"),
        _jwk(small, "small"),
        {**private, "kid": "leaked"},
        {"kty": "RSA", "n": "!", "kid": "broken"},
        _jwk(EC_KEY, "good"),
    ]
    assert [k["kid"] for k in await verifier.keys.describe()] == ["good"]
    for text in ("'small': RSA under", "'leaked': the issuer published", "'broken': it can't"):
        assert text in caplog.text


async def test_a_key_is_only_used_for_its_own_algorithm(
    provider: Provider, verifier: TokenVerifier
) -> None:
    provider.keys = [_jwk(RSA_KEY, "rsa-1", alg="RS256"), _jwk(EC_KEY, "ec-1")]
    assert (await _refusal(verifier, token(alg="RS512"))).reason == "unknown"
    assert (await _refusal(verifier, token(kid="ec-1"))).reason == "unknown"


async def test_a_token_without_a_key_id_needs_an_unambiguous_key(
    provider: Provider, verifier: TokenVerifier, clock: Clock
) -> None:
    provider.keys = [_jwk(RSA_KEY), _jwk(EC_KEY)]
    assert await verifier.verify(token(kid=None))
    provider.keys.append(_jwk(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
    clock.now += KEYS_TTL
    assert (await _refusal(verifier, token(kid=None))).reason == "unknown"


async def test_the_key_url_can_be_configured(provider: Provider) -> None:
    made = TokenVerifier(config(jwks_url="https://keys.example.com/k"), provider.transport)
    assert await made.verify(token())
    assert provider.requests == ["https://keys.example.com/k"]
    await made.aclose()


# --- the API ------------------------------------------------------------------------------


@pytest.fixture
def api(database_url: str, provider: Provider) -> Iterator[TestClient]:
    settings = _settings(database_url=database_url, auth_failure_burst=3)
    with TestClient(create_app(settings, oidc_transport=provider.transport)) as client:
        for name in ("shop", "blog", "docs"):
            response = client.post(
                "/v1/sites",
                json={"name": name, "allowed_origins": [f"https://{name}.example.com"]},
                headers=_bearer(token(groups=["sec-admins"])),
            )
            assert response.status_code == 201, response.text
        yield client


POLICY = {"kind": "origin", "match": "https://js.psp.example", "justification": "PSP."}


def test_the_audit_trail_names_the_person(api: TestClient, spans: InMemorySpanExporter) -> None:
    admin = _bearer(token(groups=["sec-admins"]))
    assert api.post("/v1/sites/shop/policies", json=POLICY, headers=admin).status_code == 201
    spoofed = {**POLICY, "match": "https://x.example", "actor": "oidc:bob@example.com"}
    response = api.post("/v1/sites/shop/policies", json=spoofed, headers=admin)
    assert response.status_code == 422
    assert response.json()["detail"].startswith("the actor is you ('oidc:alice@example.com')")
    events = api.get("/v1/sites/shop/audit", headers=admin).json()["events"]
    assert [e["actor"] for e in events] == ["oidc:alice@example.com"]
    users = {(s.attributes or {}).get("enduser.id") for s in spans.get_finished_spans()}
    assert "oidc:alice@example.com" in users


def test_roles_differ_per_site(api: TestClient) -> None:
    # Operator on shop, reader on blog, nothing on docs.
    team = _bearer(token(groups=["shop-team"]))
    listed = api.get("/v1/sites", headers=team).json()["sites"]
    assert sorted(s["name"] for s in listed) == ["blog", "shop"]
    assert api.get("/v1/sites/blog", headers=team).status_code == 200
    assert api.get("/v1/sites/docs", headers=team).status_code == 404
    assert api.post("/v1/sites/shop/schedule/pause", headers=team).status_code == 200

    response = api.post("/v1/sites/blog/schedule/pause", headers=team)
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "'oidc:alice@example.com' doesn't have the operator role on site 'blog'"
    )
    # A site they can't read looks like one that doesn't exist.
    hidden = api.post("/v1/sites/docs/schedule/pause", headers=team)
    missing = api.post("/v1/sites/nope/schedule/pause", headers=team)
    assert (hidden.status_code, missing.status_code) == (404, 404)
    assert hidden.json()["detail"].replace("docs", "nope") == missing.json()["detail"]

    response = api.post("/v1/sites/shop/policies", json=POLICY, headers=team)
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "'oidc:alice@example.com' has these roles: operator@shop, reader@blog; this needs admin"
    )

    # Reading everywhere and operating one site.
    both = _bearer(token(groups=["shop-team", "engineering"]))
    assert api.get("/v1/sites/docs", headers=both).status_code == 200
    assert api.post("/v1/sites/docs/schedule/pause", headers=both).status_code == 403
    assert api.post("/v1/sites/shop/schedule/resume", headers=both).status_code == 200


def test_an_endpoint_that_spans_every_site_needs_a_role_on_all(
    database_url: str, provider: Provider
) -> None:
    settings = _settings(database_url=database_url, oidc_role_map="admin@shop=shop-team")
    with TestClient(create_app(settings, oidc_transport=provider.transport)) as client:
        response = client.get("/v1/webhooks", headers=_bearer(token(groups=["shop-team"])))
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "'oidc:alice@example.com' is limited to some sites; this endpoint covers every site "
        "and needs a role on all of them"
    )


def test_an_account_alone_gives_nothing(api: TestClient) -> None:
    for groups in ([], ["chess"], "sec-admins-of-something-else", {"sec-admins": True}):
        response = api.get("/v1/sites", headers=_bearer(token(groups=groups)))
        assert response.status_code == 403
        assert "has these roles: none; this needs reader" in response.json()["detail"]


def test_only_forged_tokens_use_up_attempts(api: TestClient) -> None:
    stale = _bearer(token(exp=int(time.time()) - 600))
    expired = _failures("expired")
    for _ in range(10):
        response = api.get("/v1/sites", headers=stale)
        assert (response.status_code, response.json()["detail"]) == (
            401,
            "the token has expired; sign in again",
        )
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'
    assert _failures("expired") == expired + 10
    forged = _bearer(token(iss="https://evil.example"))
    codes = [api.get("/v1/sites", headers=forged).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]


def test_api_keys_work_while_the_provider_is_down(database_url: str, provider: Provider) -> None:
    provider.down = True
    key = _issue(database_url, "ci", ApiKeyRole.READER)
    unavailable = _failures("unavailable")
    settings = _settings(database_url=database_url, auth_failure_burst=1)
    with TestClient(create_app(settings, oidc_transport=provider.transport)) as client:
        for _ in range(3):
            response = client.get("/v1/sites", headers=_bearer(token()))
            assert response.status_code == 503
            assert int(response.headers["retry-after"]) > 0
        assert client.get("/v1/sites", headers=_bearer(key)).status_code == 200
        assert "an API key or a token" in client.get("/v1/sites").json()["detail"]
    assert _failures("unavailable") == unavailable + 3


def test_without_an_issuer_a_token_is_just_a_bad_key(sqlite_url: str) -> None:
    settings = Settings(database_url=sqlite_url, auth_mode="api_key")
    with TestClient(create_app(settings)) as client:
        response = client.get("/v1/sites", headers=_bearer(token()))
    assert (response.status_code, response.json()["detail"]) == (401, "the API key is malformed")


# --- the CLI, against the example issuer --------------------------------------------------

example = _load("oidc_issuer")
runner = CliRunner()


@pytest.fixture
def issuer(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    with example.start() as running:
        monkeypatch.setenv("SENTINEL_AUTH_MODE", "api_key")
        monkeypatch.setenv("SENTINEL_OIDC_ISSUER", running.url)
        monkeypatch.setenv("SENTINEL_OIDC_AUDIENCE", AUDIENCE)
        monkeypatch.setenv("SENTINEL_OIDC_ROLE_MAP", ROLE_MAP)
        yield running


def test_oidc_check_shows_who_a_token_names(issuer: Any, tmp_path: Path) -> None:
    result = runner.invoke(cli, ["oidc", "check"])
    assert result.exit_code == 0, result.output
    assert f"key       {issuer.kid}  ES256" in result.output

    minted = httpx.post(
        f"{issuer.url}/token", data={"email": "bob@example.com", "groups": ["shop-team"]}
    ).text
    path = tmp_path / "token"
    path.write_text(minted + "\n")
    result = runner.invoke(cli, ["oidc", "check", "--token-file", str(path)])
    assert result.exit_code == 0, result.output
    assert "actor     oidc:bob@example.com" in result.output
    assert "role      operator on site shop  (from 'shop-team')" in result.output
    assert minted not in result.output

    result = runner.invoke(cli, ["oidc", "check", "--token-file", "-", "--json"], input=minted)
    assert result.exit_code == 0, result.output
    out = json.loads(result.output)
    assert out["token"]["actor"] == "oidc:bob@example.com"
    assert out["token"]["roles"][0] == {"role": "operator", "site": "shop", "from": "shop-team"}


def test_oidc_check_fails_for_tokens_that_would_not_work(issuer: Any) -> None:
    check = ["oidc", "check", "--token-file", "-"]
    result = runner.invoke(cli, check, input=issuer.token("bob@example.com", ["chess"]))
    assert result.exit_code == 1
    assert "can sign in but not do anything" in result.output
    result = runner.invoke(cli, check, input=issuer.token("bob@example.com", [], ttl=-600))
    assert result.exit_code == 1
    assert "error: token refused: the token has expired" in result.output
    before = issuer.token("bob@example.com", ["sec-admins"])
    assert httpx.post(f"{issuer.url}/rotate").json()["kid"] == issuer.kid
    result = runner.invoke(cli, check, input=before)
    assert result.exit_code == 1
    assert "a key its issuer doesn't publish" in result.output


def test_oidc_check_configuration_errors(issuer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    result = runner.invoke(cli, ["oidc", "check", "--token-file", "/nonexistent"])
    assert (result.exit_code, "cannot read the token" in result.output) == (2, True)
    monkeypatch.setenv("SENTINEL_OIDC_ROLE_MAP", "root=ops")
    result = runner.invoke(cli, ["oidc", "check"])
    assert (result.exit_code, "unknown role 'root'" in result.output) == (2, True)
    monkeypatch.delenv("SENTINEL_OIDC_ISSUER")
    monkeypatch.setenv("SENTINEL_OIDC_ROLE_MAP", "")
    monkeypatch.setenv("SENTINEL_OIDC_AUDIENCE", "")
    result = runner.invoke(cli, ["oidc", "check"])
    assert (result.exit_code, "SENTINEL_OIDC_ISSUER is not set" in result.output) == (2, True)


def test_oidc_check_says_when_the_issuer_is_unreachable(
    issuer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_OIDC_ISSUER", "http://127.0.0.1:1")
    result = runner.invoke(cli, ["oidc", "check"])
    assert result.exit_code == 1
    assert "error: can't fetch the keys: http://127.0.0.1:1/.well-known" in result.output


def test_the_example_issuer_answers_only_what_it_should(issuer: Any) -> None:
    assert httpx.get(f"{issuer.url}/nope").status_code == 404
    assert httpx.post(f"{issuer.url}/token", data={"groups": "x"}).status_code == 400


def test_auth_failure_reasons_are_documented() -> None:
    (family,) = [m for m in REGISTRY.collect() if m.name == "sentinel_auth_failures"]
    assert all(reason in family.documentation for reason in ("claims", "unavailable"))
