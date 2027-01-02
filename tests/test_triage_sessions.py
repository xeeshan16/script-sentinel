"""Keeping triage sign-ins past their token: ``SENTINEL_TRIAGE_SESSION_HOURS``.

The first half walks the flow against the example issuer on loopback, through the API: the
sign-in sets the cookie, ``POST /triage/session`` renews (reusing a fresh token, or
refreshing at the provider, which rotates refresh tokens and revokes a grant whose token
is used twice), and ``DELETE /triage/session`` signs out. The second half drives
:class:`SessionStore` directly against a scripted provider, for the cases the example
issuer can't produce (another person, another nonce, a provider that is down).
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx
import pytest
import typer
from fastapi import FastAPI
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY
from sqlalchemy import func, select

from script_sentinel import cli
from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import TriageSession
from script_sentinel.oidc import (
    OidcConfigError,
    ProviderUnavailableError,
    TokenVerifier,
    parse_role_map,
)
from script_sentinel.oidc_login import LoginClient, LoginConfig, LoginError, SignedIn
from script_sentinel.sealing import Keyring, generate_key
from script_sentinel.triage_sessions import (
    REUSE_MARGIN,
    SESSION_COOKIE,
    SessionConfig,
    SessionEndedError,
    SessionStore,
)
from tests import testdb
from tests.test_api_auth import _bearer
from tests.test_oidc import Provider, config, token
from tests.test_triage_sign_in import CLIENT, Browser, _settings, example

PAGE = "https://testserver/triage"
KEYRING = Keyring.parse(f"k1={generate_key()}")


def _sessions(outcome: str) -> float:
    return REGISTRY.get_sample_value("sentinel_triage_sessions_total", {"outcome": outcome}) or 0.0


@pytest.fixture
def issuer() -> Iterator[Any]:
    with example.start() as running:
        yield running


def _app(
    issuer_url: str, database_url: str, *, keyring: Keyring | None = KEYRING, **changes: Any
) -> FastAPI:
    settings = _settings(issuer_url, database_url, triage_session_hours=8, **changes)
    return create_app(settings, webhook_keyring=keyring)


@pytest.fixture
def app(issuer: Any, database_url: str) -> Iterator[TestClient]:
    # https: the cookie is Secure, so a client on http:// would neither keep nor send it.
    with TestClient(_app(issuer.url, database_url), base_url="https://testserver") as client:
        yield client


def _sign_in(client: TestClient, issuer: Any, groups: str = "sec-admins") -> dict[str, Any]:
    browser = Browser(issuer.url)
    back = browser.authorize(groups, redirect_uri=PAGE)
    response = client.post(
        "/triage/token", json=browser.exchange_body(back["code"], redirect_uri=PAGE)
    )
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def _renew(client: TestClient, handle: str | None = None) -> httpx.Response:
    """Renew with the client's cookie, or with ``handle`` as the cookie (another browser,
    or another replica)."""
    headers = {"cookie": f"{SESSION_COOKIE}={handle}"} if handle else None
    response: httpx.Response = client.post("/triage/session", json={}, headers=headers)
    return response


async def _rows(database_url: str) -> list[TriageSession]:
    engine = make_engine(database_url)
    try:
        async with make_sessionmaker(engine)() as db:
            return list((await db.execute(select(TriageSession))).scalars())
    finally:
        await engine.dispose()


# --- settings -----------------------------------------------------------------------------


def test_sessions_need_a_sign_in_to_keep(sqlite_url: str) -> None:
    settings = Settings(database_url=sqlite_url, triage_session_hours=8)
    with pytest.raises(OidcConfigError, match="needs SENTINEL_TRIAGE_OIDC_CLIENT_ID"):
        settings.triage_session_config(None)
    assert Settings(database_url=sqlite_url).triage_session_config(None) is None


def test_sessions_need_a_keyring(issuer: Any, sqlite_url: str) -> None:
    with pytest.raises(OidcConfigError, match="needs a keyring"):
        _app(issuer.url, sqlite_url, keyring=None)


def test_serve_stops_cleanly_on_a_session_without_a_keyring(
    issuer: Any, sqlite_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = _settings(issuer.url, sqlite_url, triage_session_hours=8)
    with pytest.raises(typer.Exit) as stopped:
        cli._triage_sign_in(settings, None)
    assert stopped.value.exit_code == 2
    assert "needs a keyring" in capsys.readouterr().err
    cli._triage_sign_in(settings, KEYRING)  # with one it passes
    broken = _settings(issuer.url, sqlite_url, triage_oidc_scopes="email")
    with pytest.raises(typer.Exit):
        cli._triage_sign_in(broken, KEYRING)


def test_the_page_learns_that_sign_ins_are_kept(app: TestClient) -> None:
    assert app.get("/triage/config").json()["sign_in"]["sessions"] is True


# --- signing in ---------------------------------------------------------------------------


async def test_a_sign_in_sets_a_cookie_only_the_session_endpoint_gets(
    app: TestClient, issuer: Any, database_url: str
) -> None:
    before = _sessions("started")
    browser = Browser(issuer.url)
    back = browser.authorize("sec-admins", redirect_uri=PAGE)
    response = app.post(
        "/triage/token", json=browser.exchange_body(back["code"], redirect_uri=PAGE)
    )
    assert response.status_code == 200, response.text
    cookie = response.headers["set-cookie"]
    handle = app.cookies[SESSION_COOKIE]
    for part in ("HttpOnly", "Secure", "SameSite=strict", "Path=/triage/session"):
        assert part.lower() in cookie.lower()
    assert f"Max-Age={8 * 3600}" in cookie
    answer = response.json()
    assert "refresh_token" not in answer  # it never reaches the browser
    ends = datetime.fromisoformat(answer["session"]["expires_at"])
    renew_at = datetime.fromisoformat(answer["session"]["renew_at"])
    token_expires = datetime.fromisoformat(answer["expires_at"])
    assert timedelta(hours=7, minutes=59) < ends - datetime.now(UTC) <= timedelta(hours=8)
    # Before the token expires, and before the session would go idle (60 minutes).
    assert renew_at <= token_expires - timedelta(seconds=60)
    assert renew_at <= datetime.now(UTC) + timedelta(minutes=59)
    assert _sessions("started") == before + 1

    [row] = await _rows(database_url)
    assert row.handle_sha256 == hashlib.sha256(handle.encode()).hexdigest()
    assert row.actor == "oidc:alice@example.com"
    assert row.refresh_token.startswith("sealed:v1:k1:")
    assert row.token.startswith("sealed:v1:k1:")
    assert answer["token"] not in row.token
    assert row.nonce_sha256 == hashlib.sha256(browser.nonce.encode()).hexdigest()
    # Bound to the row: the refresh token doesn't open as the token field.
    with pytest.raises(Exception, match="does not open"):
        KEYRING.open(row.refresh_token, f"triage-session/{row.id}/token")


def test_the_cookie_follows_a_configured_page_address(issuer: Any, sqlite_url: str) -> None:
    url = "https://sentinel.example.com/tools/triage"
    with TestClient(
        _app(issuer.url, sqlite_url, triage_oidc_redirect_url=url),
        base_url="https://sentinel.example.com",
    ) as client:
        browser = Browser(issuer.url)
        back = browser.authorize(redirect_uri=url)
        response = client.post(
            "/triage/token", json=browser.exchange_body(back["code"], redirect_uri=url)
        )
        assert response.status_code == 200, response.text
        assert "path=/tools/triage/session" in response.headers["set-cookie"].lower()


# --- renewing -----------------------------------------------------------------------------


def test_a_fresh_token_is_handed_to_the_next_tab_without_asking_the_provider(
    app: TestClient, issuer: Any
) -> None:
    signed_in = _sign_in(app, issuer)
    before = _sessions("reused")
    renewed = _renew(app)
    assert renewed.status_code == 200, renewed.text
    assert renewed.headers["cache-control"] == "no-store"
    assert renewed.json()["token"] == signed_in["token"]
    assert renewed.json()["session"]["expires_at"] == signed_in["session"]["expires_at"]
    assert _sessions("reused") == before + 1


async def test_a_token_near_its_end_is_renewed_at_the_provider(
    app: TestClient, issuer: Any, database_url: str
) -> None:
    issuer.token_ttl = int(REUSE_MARGIN.total_seconds()) - 10
    signed_in = _sign_in(app, issuer)
    [row] = await _rows(database_url)
    before = _sessions("renewed")
    first = _renew(app)
    assert first.status_code == 200, first.text
    fresh = first.json()["token"]
    assert fresh != signed_in["token"]
    assert _sessions("renewed") == before + 1
    who = app.get("/v1/whoami", headers=_bearer(fresh)).json()
    assert who["actor"] == "oidc:alice@example.com"
    # The issuer rotated the refresh token; the new one was kept, so renewing again works
    # (the old one, used twice, would have ended the grant).
    [renewed_row] = await _rows(database_url)
    assert renewed_row.refresh_token != row.refresh_token
    second = _renew(app)
    assert second.status_code == 200, second.text
    assert second.json()["token"] != fresh


async def test_a_grant_the_provider_revoked_ends_the_session(
    app: TestClient, issuer: Any, database_url: str
) -> None:
    issuer.token_ttl = 30
    _sign_in(app, issuer)
    [row] = await _rows(database_url)
    refresh_token = KEYRING.open(row.refresh_token, f"triage-session/{row.id}/refresh")
    httpx.post(f"{issuer.url}/revoke", data={"token": refresh_token})
    before = _sessions("refused")
    ended = _renew(app)
    assert ended.status_code == 401
    assert ended.json()["ended"] == "refused"
    assert "the identity provider refused the renewal (invalid_grant" in ended.json()["detail"]
    assert "max-age=0" in ended.headers["set-cookie"].lower()
    assert _sessions("refused") == before + 1
    assert await _rows(database_url) == []


def test_without_a_cookie_there_is_nothing_to_renew(app: TestClient) -> None:
    response = _renew(app)
    assert response.status_code == 401
    assert response.json()["detail"] == "this browser has no session; sign in"


def test_unknown_handles_use_up_the_address_attempts(app: TestClient) -> None:
    for _ in range(5):
        response = _renew(app, "x" * 43)
        assert response.status_code == 401
        assert response.json()["ended"] == "unknown"
    throttled = _renew(app, "x" * 43)
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers


def test_a_renewal_must_be_json(app: TestClient, issuer: Any) -> None:
    _sign_in(app, issuer)
    response = app.post("/triage/session", content=b"", headers={"content-type": "text/plain"})
    assert response.status_code == 415


def test_a_provider_that_is_down_keeps_the_session(
    app: TestClient, issuer: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    issuer.token_ttl = 30
    _sign_in(app, issuer)
    login = app.app.state.triage_login  # type: ignore[attr-defined]

    async def down(_refresh_token: str) -> SignedIn:
        raise ProviderUnavailableError("the token endpoint answered 502")

    monkeypatch.setattr(login, "refresh", down)
    response = _renew(app)
    assert response.status_code == 503
    assert response.headers["retry-after"]
    assert "set-cookie" not in response.headers
    monkeypatch.undo()
    assert _renew(app).status_code == 200


def test_another_replica_renews_and_checks_its_own_role_map(issuer: Any, database_url: str) -> None:
    issuer.token_ttl = 30
    with TestClient(_app(issuer.url, database_url), base_url="https://testserver") as one:
        _sign_in(one, issuer)
        handle = one.cookies[SESSION_COOKIE]
    other = _app(issuer.url, database_url, oidc_role_map="reader=engineering")
    with TestClient(other, base_url="https://testserver") as two:
        ended = _renew(two, handle)
        assert ended.status_code == 403
        assert ended.json()["ended"] == "no_role"
        assert "your groups give no role here" in ended.json()["detail"]


def test_a_dropped_keyring_key_ends_its_sessions(issuer: Any, database_url: str) -> None:
    with TestClient(_app(issuer.url, database_url), base_url="https://testserver") as one:
        _sign_in(one, issuer)
        handle = one.cookies[SESSION_COOKIE]
    rotated = Keyring.parse(f"k2={generate_key()}")
    with TestClient(
        _app(issuer.url, database_url, keyring=rotated), base_url="https://testserver"
    ) as two:
        ended = _renew(two, handle)
        assert ended.status_code == 401
        assert ended.json()["ended"] == "unreadable"


# --- signing out --------------------------------------------------------------------------


async def test_signing_out_ends_the_session_here_and_at_the_provider(
    app: TestClient, issuer: Any, database_url: str
) -> None:
    _sign_in(app, issuer)
    [row] = await _rows(database_url)
    refresh_token = KEYRING.open(row.refresh_token, f"triage-session/{row.id}/refresh")
    before = _sessions("signed_out")
    response = app.delete("/triage/session")
    assert response.status_code == 204
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert _sessions("signed_out") == before + 1
    assert await _rows(database_url) == []
    # Revoked at the issuer too, so a copy of it renews nothing.
    refused = httpx.post(
        f"{issuer.url}/token",
        data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": CLIENT},
    )
    assert refused.status_code == 400
    # Signing out twice, or without a session, is fine.
    assert app.delete("/triage/session").status_code == 204
    assert _renew(app).status_code == 401


def test_the_session_endpoints_are_off_without_sessions(issuer: Any, sqlite_url: str) -> None:
    with TestClient(create_app(_settings(issuer.url, sqlite_url))) as client:
        assert client.post("/triage/session", json={}).status_code == 404
        assert client.delete("/triage/session").status_code == 404


# --- the store, against a scripted provider -----------------------------------------------


@dataclass
class ScriptedLogin:
    """Stands in for LoginClient: checks tokens with a real verifier, refreshes as told."""

    provider: Provider = field(default_factory=Provider)
    answers: list[SignedIn | Exception] = field(default_factory=list)
    refreshed: list[str] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)
    delay: float = 0.0

    def __post_init__(self) -> None:
        self.verifier = TokenVerifier(config(), self.provider.transport)

    async def signed_in(self, refresh_token: str | None = "rt-0", **claims: Any) -> SignedIn:
        minted = token(**claims)
        identity = await self.verifier.verify(minted)
        return SignedIn(minted, identity, refresh_token=refresh_token, nonce=claims.get("nonce"))

    async def refresh(self, refresh_token: str) -> SignedIn:
        self.refreshed.append(refresh_token)
        await asyncio.sleep(self.delay)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def revoke(self, refresh_token: str) -> bool:
        self.revoked.append(refresh_token)
        return True


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
async def sessionmaker(database_url: str) -> AsyncIterator[Any]:
    engine = make_engine(database_url)
    try:
        yield make_sessionmaker(engine)
    finally:
        await engine.dispose()


def _store(sessionmaker: Any, login: ScriptedLogin, clock: Clock | None = None) -> SessionStore:
    return SessionStore(
        sessionmaker,
        KEYRING,
        cast(LoginClient, login),
        SessionConfig(max_age=timedelta(hours=8), idle=timedelta(minutes=60)),
        clock=clock or Clock(),
    )


async def _started(store: SessionStore, login: ScriptedLogin, **claims: Any) -> str:
    started = await store.start(await login.signed_in(**claims))
    assert started is not None
    return started[0]


async def test_nothing_is_kept_without_a_refresh_token(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    before = _sessions("no_refresh_token")
    assert await _store(sessionmaker, login).start(await login.signed_in(None)) is None
    assert _sessions("no_refresh_token") == before + 1


async def test_sessions_end_at_their_end_or_when_idle(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    clock = Clock()
    store = _store(sessionmaker, login, clock)
    handle = await _started(store, login, exp=int(clock.now.timestamp()) + 7200)
    clock.now += timedelta(minutes=59)
    await store.renew(handle)  # the token is still fresh: reused, and the idle clock resets
    assert login.refreshed == []
    clock.now += timedelta(minutes=61)
    with pytest.raises(SessionEndedError) as idle:
        await store.renew(handle)
    assert (idle.value.outcome, idle.value.status) == ("idle", 401)
    # Gone: asking again is an unknown handle, which counts as a failed attempt.
    with pytest.raises(SessionEndedError) as gone:
        await store.renew(handle)
    assert (gone.value.outcome, gone.value.counted) == ("unknown", True)

    handle = await _started(store, login)
    for _ in range(8):  # an open page renews every 55 minutes...
        clock.now += timedelta(minutes=55)
        login.answers.append(await login.signed_in("rt-next"))
        await store.renew(handle)
    clock.now += timedelta(minutes=55)  # ...until eight hours are up
    with pytest.raises(SessionEndedError, match="reached its end"):
        await store.renew(handle)


async def test_starting_a_session_prunes_ended_ones(database_url: str, sessionmaker: Any) -> None:
    login = ScriptedLogin()
    clock = Clock()
    store = _store(sessionmaker, login, clock)
    await _started(store, login)
    await _started(store, login)
    clock.now += timedelta(hours=9)
    await _started(store, login)
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(TriageSession)) == 1


async def test_a_renewal_must_name_the_same_person_and_sign_in(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    store = _store(sessionmaker, login)
    soon = int(datetime.now(UTC).timestamp()) + 60  # under the reuse margin: refreshes
    handle = await _started(store, login, exp=soon, nonce="n-sign-in")
    login.answers.append(await login.signed_in("rt-1", sub="u-2"))
    with pytest.raises(SessionEndedError) as changed:
        await store.renew(handle)
    assert changed.value.outcome == "changed"

    handle = await _started(store, login, exp=soon, nonce="n-sign-in")
    login.answers.append(await login.signed_in("rt-1", nonce="n-other"))
    with pytest.raises(SessionEndedError) as nonce:
        await store.renew(handle)
    assert nonce.value.outcome == "nonce"

    # A renewed ID token without a nonce, or with the sign-in's, is fine; a provider that
    # doesn't rotate (no refresh token in the answer) keeps the old one in use.
    handle = await _started(store, login, exp=soon, nonce="n-sign-in")
    login.answers.append(await login.signed_in(None, exp=soon))
    login.answers.append(await login.signed_in(None, nonce="n-sign-in"))
    await store.renew(handle)
    await store.renew(handle)
    assert login.refreshed[-2:] == ["rt-0", "rt-0"]


async def test_refusals_from_the_provider_end_the_session(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    store = _store(sessionmaker, login)
    soon = int(datetime.now(UTC).timestamp()) + 60
    handle = await _started(store, login, exp=soon)
    login.answers.append(LoginError(400, "refused", "the provider refused", counted=True))
    with pytest.raises(SessionEndedError) as refused:
        await store.renew(handle)
    assert (refused.value.outcome, refused.value.counted) == ("refused", False)

    # A provider that can't be reached is not the session's end.
    handle = await _started(store, login, exp=soon)
    login.answers.append(ProviderUnavailableError("down"))
    with pytest.raises(ProviderUnavailableError):
        await store.renew(handle)
    login.answers.append(await login.signed_in("rt-1"))
    await store.renew(handle)


async def test_a_token_that_no_longer_gives_a_role_is_not_reused(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    store = _store(sessionmaker, login)
    handle = await _started(store, login)
    nobody = parse_role_map("admin=some-other-group")
    login.verifier = TokenVerifier(config(grants=nobody), login.provider.transport)
    login.answers.append(LoginError(403, "no_role", "no role here", counted=False))
    with pytest.raises(SessionEndedError) as ended:
        await store.renew(handle)
    assert (ended.value.outcome, ended.value.status) == ("no_role", 403)
    assert login.refreshed == ["rt-0"]


async def test_tabs_renewing_at_once_refresh_once(sessionmaker: Any) -> None:
    login = ScriptedLogin(delay=0.05)
    store = _store(sessionmaker, login)
    soon = int(datetime.now(UTC).timestamp()) + 60
    handle = await _started(store, login, exp=soon)
    login.answers.append(await login.signed_in("rt-1"))  # good for 10 minutes
    first, second, third = await asyncio.gather(*(store.renew(handle) for _ in range(3)))
    assert login.refreshed == ["rt-0"]
    assert first.signed_in.token == second.signed_in.token == third.signed_in.token


@pytest.fixture
def postgres_url(_postgres_database: str) -> str:
    testdb.reset_postgres(_postgres_database)  # asyncio.run: not from a running loop
    return _postgres_database


async def test_replicas_renewing_at_once_refresh_once(postgres_url: str) -> None:
    """Two stores (two API processes) share the session through PostgreSQL's row lock."""
    engines = [make_engine(postgres_url) for _ in range(2)]
    try:
        login = ScriptedLogin(delay=0.2)
        one, two = (_store(make_sessionmaker(engine), login) for engine in engines)
        soon = int(datetime.now(UTC).timestamp()) + 60
        handle = await _started(one, login, exp=soon)
        login.answers.append(await login.signed_in("rt-1"))
        first, second = await asyncio.gather(one.renew(handle), two.renew(handle))
        assert login.refreshed == ["rt-0"]
        assert first.signed_in.token == second.signed_in.token
    finally:
        for engine in engines:
            await engine.dispose()


async def test_ending_revokes_at_the_provider(sessionmaker: Any) -> None:
    login = ScriptedLogin()
    store = _store(sessionmaker, login)
    handle = await _started(store, login)
    assert await store.end("not a handle") is False
    assert await store.end(handle) is True
    assert login.revoked == ["rt-0"]
    assert await store.end(handle) is False

    # A session its keyring can no longer open still ends; there is nothing to revoke.
    handle = await _started(store, login)
    rotated = SessionStore(
        sessionmaker,
        Keyring.parse(f"k2={generate_key()}"),
        cast(LoginClient, login),
        store.config,
    )
    assert await rotated.end(handle) is True
    assert login.revoked == ["rt-0"]


async def test_a_handle_that_could_not_have_been_issued_is_refused_early(
    sessionmaker: Any,
) -> None:
    store = _store(sessionmaker, ScriptedLogin())
    for handle in ("", "short", "x" * 44, "!" * 43):
        with pytest.raises(SessionEndedError) as refused:
            await store.renew(handle)
        assert (refused.value.outcome, refused.value.counted) == ("unknown", True)


# --- the client's half --------------------------------------------------------------------


class TokenEndpoint(Provider):
    """Discovery with token and revocation endpoints that answer as scripted."""

    def __init__(self, answer: Any = None, status: int = 200, revocation: bool = True) -> None:
        super().__init__()
        self.discovery = {
            "issuer": "https://login.example.com/realms/eng",
            "jwks_uri": "https://login.example.com/realms/eng/jwks",
            "authorization_endpoint": "https://login.example.com/realms/eng/auth",
            "token_endpoint": "https://login.example.com/realms/eng/token",
            **(
                {"revocation_endpoint": "https://login.example.com/realms/eng/revoke"}
                if revocation
                else {}
            ),
        }
        self.answer = answer
        self.token_status = status
        self.posted: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and not self.down:
            self.posted.append(request)
            return httpx.Response(self.token_status, json=self.answer)
        return super().handle(request)


def _login(endpoint: TokenEndpoint, **changes: Any) -> LoginClient:
    verifier = TokenVerifier(config(), endpoint.transport)
    settings = LoginConfig(client_id="script-sentinel", token="access_token", **changes)
    return LoginClient(settings, verifier, endpoint.transport)


async def test_the_client_refreshes_with_the_refresh_token_grant() -> None:
    fresh = token()
    endpoint = TokenEndpoint({"access_token": fresh, "refresh_token": "rt-2"})
    login = _login(endpoint)
    renewed = await login.refresh("rt-1")
    assert (renewed.token, renewed.refresh_token, renewed.nonce) == (fresh, "rt-2", None)
    form = dict(httpx.QueryParams(endpoint.posted[0].content.decode()))
    assert form == {
        "grant_type": "refresh_token",
        "refresh_token": "rt-1",
        "client_id": "script-sentinel",
    }
    endpoint.answer = {"access_token": fresh}
    assert (await login.refresh("rt-2")).refresh_token is None  # not rotated: keep the old
    await login.aclose()


async def test_a_confidential_client_revokes_with_its_credentials() -> None:
    endpoint = TokenEndpoint({})
    login = _login(endpoint, client_secret="s3cret")
    assert await login.revoke("rt-1") is True
    request = endpoint.posted[0]
    assert str(request.url).endswith("/revoke")
    assert request.headers["authorization"].startswith("Basic ")
    form = dict(httpx.QueryParams(request.content.decode()))
    assert form == {"token": "rt-1", "token_type_hint": "refresh_token"}
    await login.aclose()


async def test_revoking_is_best_effort() -> None:
    without = _login(TokenEndpoint({}, revocation=False))
    assert await without.revoke("rt-1") is False
    await without.aclose()
    failing = TokenEndpoint({}, status=503)
    login = _login(failing)
    assert await login.revoke("rt-1") is False
    failing.down = True
    assert await login.revoke("rt-1") is False  # endpoints are cached; the POST fails
    await login.aclose()
    unreachable = TokenEndpoint({})
    unreachable.down = True
    gone = _login(unreachable)
    assert await gone.revoke("rt-1") is False
    await gone.aclose()


async def test_a_refresh_the_provider_refuses_says_so() -> None:
    endpoint = TokenEndpoint({"error": "invalid_grant"}, status=400)
    login = _login(endpoint)
    with pytest.raises(LoginError, match=r"refused the renewal \(invalid_grant\)"):
        await login.refresh("rt-1")
    await login.aclose()
