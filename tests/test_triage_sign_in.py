"""Signing in on the triage page through the identity provider: the settings, the page's
configuration, and the code exchange at ``POST /triage/token``.

Most tests run the example issuer (``examples/oidc_issuer.py``) for real on loopback and
walk the flow without a browser: the form post the person's browser would make, the
redirect with a code, then the exchange. ``tests/test_triage_page.py`` does it in Chromium.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.oidc import OidcConfigError, TokenVerifier
from script_sentinel.oidc_login import LoginClient, LoginConfig, LoginError, _refusal
from tests.test_api_auth import _bearer
from tests.test_examples import _load
from tests.test_oidc import ISSUER, Provider, config, token

example = _load("oidc_issuer")
ROLE_MAP = "admin=sec-admins; reader=engineering; operator@shop=shop-team"
CLIENT = "triage"
REDIRECT = "http://testserver/triage"


def _sign_ins(outcome: str) -> float:
    return REGISTRY.get_sample_value("sentinel_triage_sign_ins_total", {"outcome": outcome}) or 0.0


@pytest.fixture
def issuer() -> Iterator[Any]:
    with example.start() as running:
        yield running


def _settings(issuer_url: str, database_url: str, **changes: Any) -> Settings:
    values: dict[str, Any] = {
        "database_url": database_url,
        "auth_mode": "api_key",
        "oidc_issuer": issuer_url,
        "oidc_audience": f"script-sentinel,{CLIENT}",
        "oidc_role_map": ROLE_MAP,
        "triage_oidc_client_id": CLIENT,
        "auth_failure_burst": 5,
        **changes,
    }
    return Settings(**values)


@pytest.fixture
def app(issuer: Any, database_url: str) -> Iterator[TestClient]:
    with TestClient(create_app(_settings(issuer.url, database_url))) as client:
        yield client


class Browser:
    """What the person's browser does at the issuer: pick who to be, come back with a code."""

    def __init__(self, issuer_url: str) -> None:
        self.issuer = issuer_url
        self.verifier = secrets.token_urlsafe(32)
        self.nonce = secrets.token_urlsafe(16)
        self.state = secrets.token_urlsafe(16)

    @property
    def challenge(self) -> str:
        digest = hashlib.sha256(self.verifier.encode()).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    def authorize(
        self,
        groups: str = "sec-admins",
        *,
        client_id: str = CLIENT,
        redirect_uri: str = REDIRECT,
        decision: str = "allow",
    ) -> dict[str, str]:
        form = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": self.state,
            "code_challenge": self.challenge,
            "nonce": self.nonce,
            "email": "alice@example.com",
            "groups": groups,
            "decision": decision,
        }
        response = httpx.post(f"{self.issuer}/authorize", data=form)
        assert response.status_code == 303, response.text
        location = urlsplit(response.headers["location"])
        assert f"{location.scheme}://{location.netloc}{location.path}" == redirect_uri
        back = {k: v[0] for k, v in parse_qs(location.query).items()}
        assert back["state"] == self.state
        return back

    def exchange_body(self, code: str, **changes: Any) -> dict[str, Any]:
        return {
            "code": code,
            "code_verifier": self.verifier,
            "redirect_uri": REDIRECT,
            "nonce": self.nonce,
            **changes,
        }


# --- settings -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        (
            {"oidc_issuer": "", "oidc_audience": "", "oidc_role_map": ""},
            "needs SENTINEL_OIDC_ISSUER",
        ),
        ({"oidc_audience": "script-sentinel"}, "add 'triage' to SENTINEL_OIDC_AUDIENCE"),
        ({"triage_oidc_scopes": "email groups"}, "must include 'openid'"),
        ({"triage_ui_enabled": False}, "no effect with SENTINEL_TRIAGE_UI_ENABLED=false"),
        ({"triage_oidc_redirect_url": "http://sentinel.example.com/triage"}, "must use https"),
        ({"triage_oidc_client_id": " "}, "is empty"),
    ],
)
def test_settings_that_cannot_work_stop_the_api(
    sqlite_url: str, changes: dict[str, Any], problem: str
) -> None:
    settings = _settings(ISSUER, sqlite_url, **changes)
    with pytest.raises(OidcConfigError, match=problem):
        settings.triage_login_config(settings.oidc_config())


def test_an_access_token_needs_no_client_audience(sqlite_url: str) -> None:
    settings = _settings(
        ISSUER, sqlite_url, oidc_audience="script-sentinel", triage_oidc_token="access_token"
    )
    login = settings.triage_login_config(settings.oidc_config())
    assert login == LoginConfig(client_id=CLIENT, token="access_token")
    assert (
        _settings(ISSUER, sqlite_url, triage_oidc_client_id=None).triage_login_config(
            settings.oidc_config()
        )
        is None
    )


# --- the page's configuration ------------------------------------------------------------


def test_without_a_client_the_page_offers_pasting_only(sqlite_url: str) -> None:
    with TestClient(create_app(Settings(database_url=sqlite_url))) as client:
        response = client.get("/triage/config")
        assert response.json() == {"sign_in": None}
        assert response.headers["cache-control"] == "no-store"
        # And there is nothing to exchange codes with.
        refused = client.post("/triage/token", json={})
        assert refused.status_code == 404


def test_the_page_learns_where_to_send_people(app: TestClient, issuer: Any) -> None:
    assert app.get("/triage/config").json() == {
        "sign_in": {
            "provider": "127.0.0.1",
            "authorization_endpoint": f"{issuer.url}/authorize",
            "client_id": CLIENT,
            "scope": "openid email profile",
            "redirect_uri": REDIRECT,
            "nonce": True,
            "sessions": False,
        }
    }


def test_a_configured_redirect_url_wins(issuer: Any, sqlite_url: str) -> None:
    url = "https://sentinel.example.com/tools/triage"
    settings = _settings(issuer.url, sqlite_url, triage_oidc_redirect_url=url)
    with TestClient(create_app(settings)) as client:
        assert client.get("/triage/config").json()["sign_in"]["redirect_uri"] == url
        browser = Browser(issuer.url)
        response = client.post("/triage/token", json=browser.exchange_body("x"))
        assert response.status_code == 400
        assert response.json()["detail"] == "the redirect URL is not this page's registered one"


def test_an_unreachable_provider_hides_the_button(sqlite_url: str) -> None:
    settings = _settings("http://127.0.0.1:1", sqlite_url)
    with TestClient(create_app(settings)) as client:
        assert client.get("/triage/config").json() == {
            "sign_in": None,
            "problem": "the identity provider can't be reached",
        }
        # API keys still work, and the page is still served.
        assert client.get("/triage").status_code == 200


# --- the exchange -------------------------------------------------------------------------


def test_a_person_signs_in_and_the_token_works_on_the_api(app: TestClient, issuer: Any) -> None:
    before = _sign_ins("ok")
    browser = Browser(issuer.url)
    back = browser.authorize("sec-admins")
    response = app.post("/triage/token", json=browser.exchange_body(back["code"]))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    answer = response.json()
    # No refresh token, and without sessions no cookie either.
    assert set(answer) == {"token", "token_type", "actor", "expires_at", "session"}
    assert answer["session"] is None
    assert "set-cookie" not in response.headers
    assert (answer["actor"], answer["token_type"]) == ("oidc:alice@example.com", "Bearer")
    assert _sign_ins("ok") == before + 1

    who = app.get("/v1/whoami", headers=_bearer(answer["token"])).json()
    assert (who["actor"], who["kind"], who["roles"]) == (
        "oidc:alice@example.com",
        "person",
        [{"role": "admin", "site": None}],
    )
    # The code was used up.
    again = app.post("/triage/token", json=browser.exchange_body(back["code"]))
    assert again.status_code == 400
    assert again.json()["detail"] == (
        "the identity provider refused the sign-in (invalid_grant: unknown or used code)"
    )


def test_a_code_needs_the_verifier_it_was_made_for(app: TestClient, issuer: Any) -> None:
    browser = Browser(issuer.url)
    back = browser.authorize()
    other = secrets.token_urlsafe(32)
    response = app.post(
        "/triage/token", json=browser.exchange_body(back["code"], code_verifier=other)
    )
    assert response.status_code == 400
    assert "PKCE check failed" in response.json()["detail"]


def test_an_id_token_must_carry_the_tabs_nonce(app: TestClient, issuer: Any) -> None:
    before = _sign_ins("nonce")
    browser = Browser(issuer.url)
    back = browser.authorize()
    body = browser.exchange_body(back["code"], nonce=secrets.token_urlsafe(16))
    response = app.post("/triage/token", json=body)
    assert response.status_code == 400
    assert "(nonce); start again" in response.json()["detail"]
    assert _sign_ins("nonce") == before + 1
    missing = browser.exchange_body(back["code"])
    del missing["nonce"]
    assert app.post("/triage/token", json=missing).status_code == 422


def test_groups_that_give_no_role_are_told_at_sign_in(app: TestClient, issuer: Any) -> None:
    browser = Browser(issuer.url)
    back = browser.authorize("chess")
    response = app.post("/triage/token", json=browser.exchange_body(back["code"]))
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "signed in as 'oidc:alice@example.com', but your groups give no role here"
    )


@pytest.mark.parametrize(
    ("body", "status", "problem"),
    [
        ({"code": "c", "code_verifier": "short", "redirect_uri": REDIRECT}, 422, "code_verifier"),
        ({"code": "", "code_verifier": "v" * 43, "redirect_uri": REDIRECT}, 422, "code"),
        ({"code": "c", "code_verifier": "v" * 43, "redirect_uri": REDIRECT, "x": 1}, 422, "x"),
        (
            {"code": "c", "code_verifier": "v" * 43, "redirect_uri": "https://evil.test/"},
            400,
            "not this page's",
        ),
        (
            {"code": "c" * 20_000, "code_verifier": "v" * 43, "redirect_uri": REDIRECT},
            413,
            "too large",
        ),
    ],
)
def test_bad_requests_are_refused_before_the_provider_is_asked(
    app: TestClient, body: dict[str, Any], status: int, problem: str
) -> None:
    response = app.post("/triage/token", json=body)
    assert response.status_code == status
    assert problem in response.json()["detail"]


def test_only_json_is_taken(app: TestClient) -> None:
    form = {"code": "c", "code_verifier": "v" * 43, "redirect_uri": REDIRECT}
    response = app.post("/triage/token", data=form)
    assert (response.status_code, response.json()["detail"]) == (
        415,
        "send the code as application/json",
    )


def test_refused_codes_use_up_the_address_attempts(app: TestClient, issuer: Any) -> None:
    browser = Browser(issuer.url)
    for _ in range(5):
        assert app.post("/triage/token", json=browser.exchange_body("guess")).status_code == 400
    before = _sign_ins("throttled")
    response = app.post("/triage/token", json=browser.exchange_body("guess"))
    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0
    assert _sign_ins("throttled") == before + 1
    # It's the same throttle as for API keys.
    assert app.get("/v1/sites", headers=_bearer("sst_nope")).status_code == 429


def test_the_access_token_can_be_the_pages_bearer(issuer: Any, sqlite_url: str) -> None:
    settings = _settings(
        issuer.url, sqlite_url, oidc_audience="script-sentinel", triage_oidc_token="access_token"
    )
    with TestClient(create_app(settings)) as client:
        assert client.get("/triage/config").json()["sign_in"]["nonce"] is False
        browser = Browser(issuer.url)
        back = browser.authorize("engineering")
        body = browser.exchange_body(back["code"])
        del body["nonce"]
        response = client.post("/triage/token", json=body)
        assert response.status_code == 200, response.text
        token_ = response.json()["token"]
        who = client.get("/v1/whoami", headers=_bearer(token_)).json()
        assert who["roles"] == [{"role": "reader", "site": None}]


# --- the client, against a scripted provider ----------------------------------------------


class TokenEndpoint(Provider):
    """The fake provider from test_oidc, with a token endpoint that answers as scripted."""

    def __init__(self, status: int = 200, answer: Any = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.discovery = {
            "issuer": ISSUER,
            "jwks_uri": f"{ISSUER}/jwks",
            "authorization_endpoint": f"{ISSUER}/auth",
            "token_endpoint": f"{ISSUER}/token",
        }
        self.token_status = status
        self.answer = answer
        self.posted: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and not self.down:
            self.posted.append(request)
            if isinstance(self.answer, bytes):
                return httpx.Response(self.token_status, content=self.answer)
            return httpx.Response(self.token_status, json=self.answer)
        return super().handle(request)


async def _client(endpoint: TokenEndpoint, **changes: Any) -> LoginClient:
    login = LoginConfig(client_id="script-sentinel", **changes)
    verifier = TokenVerifier(config(), endpoint.transport)
    return LoginClient(login, verifier, endpoint.transport)


async def test_a_confidential_client_authenticates_with_basic() -> None:
    endpoint = TokenEndpoint(answer={"id_token": token(groups=["sec-admins"], nonce="n" * 16)})
    login = await _client(endpoint, client_secret="s3cret:/+")
    signed_in = await login.exchange("code-1", "v" * 43, REDIRECT, "n" * 16)
    assert signed_in.identity.actor == "oidc:alice@example.com"
    [posted] = endpoint.posted
    expected = base64.b64encode(b"script-sentinel:s3cret%3A%2F%2B").decode()
    assert posted.headers["authorization"] == f"Basic {expected}"
    form = parse_qs(posted.content.decode())
    assert "client_id" not in form
    assert form["grant_type"] == ["authorization_code"]
    assert form["code_verifier"] == ["v" * 43]
    await login.aclose()


@pytest.mark.parametrize(
    ("status", "answer", "outcome", "problem"),
    [
        (200, {"access_token": "x"}, "rejected", "answer has no id_token"),
        (
            200,
            {"id_token": "not.a.jwt"},
            "rejected",
            "wouldn't be accepted: the token is malformed",
        ),
        (200, {"id_token": token(aud="wiki", nonce="n" * 16)}, "rejected", "another application"),
        (401, {"error": "invalid_client"}, "refused", "(invalid_client)"),
        (400, {"error": 'x"y'}, "refused", "(no reason given)"),
        (400, b"<html>", "refused", "(no reason given)"),
    ],
)
async def test_what_the_provider_answers_is_checked(
    status: int, answer: Any, outcome: str, problem: str
) -> None:
    login = await _client(TokenEndpoint(status, answer))
    with pytest.raises(LoginError) as raised:
        await login.exchange("code-1", "v" * 43, REDIRECT, "n" * 16)
    assert raised.value.outcome == outcome
    assert problem in str(raised.value)
    await login.aclose()


async def test_a_failing_provider_is_not_the_callers_fault() -> None:
    from script_sentinel.oidc import ProviderUnavailableError

    login = await _client(TokenEndpoint(500, {"error": "server_error"}))
    with pytest.raises(ProviderUnavailableError, match="answered 500"):
        await login.exchange("code-1", "v" * 43, REDIRECT, "n" * 16)
    await login.aclose()

    down = TokenEndpoint()
    login = await _client(down)
    await login.endpoints()  # known from before the outage
    down.down = True
    with pytest.raises(ProviderUnavailableError, match="ConnectError"):
        await login.exchange("code-1", "v" * 43, REDIRECT, "n" * 16)
    # The endpoints stay known while the provider is down.
    assert (await login.endpoints()).token == f"{ISSUER}/token"
    await login.aclose()


async def test_endpoints_the_provider_names_must_be_safe_to_use() -> None:
    from script_sentinel.oidc import ProviderUnavailableError

    endpoint = TokenEndpoint()
    endpoint.discovery["token_endpoint"] = "http://login.example.com/token"
    login = await _client(endpoint)
    with pytest.raises(ProviderUnavailableError, match=r"token_endpoint .* must use https"):
        await login.endpoints()
    await login.aclose()


def test_the_providers_words_are_cut_to_one_short_line() -> None:
    long = {"error": "invalid_grant", "error_description": "bad\n\tcode " + "x" * 500}
    shown = _refusal(long)
    assert shown.startswith("invalid_grant: bad code xxx")
    assert len(shown) == len("invalid_grant: ") + 300
    assert (
        _refusal({"error": "invalid_grant", "error_description": "\u202eevil"}) == "invalid_grant"
    )
    assert _refusal([]) == "no reason given"


def test_the_example_issuer_checks_what_it_is_asked(issuer: Any) -> None:
    browser = Browser(issuer.url)
    assert httpx.get(f"{issuer.url}/authorize?response_type=token").status_code == 400
    page = httpx.get(
        f"{issuer.url}/authorize",
        params={
            "response_type": "code",
            "client_id": CLIENT,
            "redirect_uri": REDIRECT,
            "state": '"><script>',
            "code_challenge": browser.challenge,
            "code_challenge_method": "S256",
        },
    )
    assert page.status_code == 200
    assert 'value="&quot;&gt;&lt;script&gt;"' in page.text
    denied = browser.authorize(decision="deny")
    assert denied["error"] == "access_denied"
    back = browser.authorize()
    wrong = httpx.post(
        f"{issuer.url}/token",
        data={
            "grant_type": "authorization_code",
            "code": back["code"],
            "client_id": "someone-else",
            "redirect_uri": REDIRECT,
            "code_verifier": browser.verifier,
        },
    )
    assert (wrong.status_code, wrong.json()["error_description"]) == (
        400,
        "not this client's code",
    )


def test_a_provider_failing_mid_sign_in_answers_503(sqlite_url: str) -> None:
    endpoint = TokenEndpoint(500, {"error": "server_error"})
    settings = _settings(ISSUER, sqlite_url, oidc_audience=f"{CLIENT}")
    before = _sign_ins("unavailable")
    with TestClient(create_app(settings, oidc_transport=endpoint.transport)) as client:
        body = Browser(ISSUER).exchange_body("code-1")
        response = client.post("/triage/token", json=body)
    assert response.status_code == 503
    assert response.json()["detail"].startswith("the identity provider can't be reached")
    assert int(response.headers["retry-after"]) > 0
    assert _sign_ins("unavailable") == before + 1


async def test_an_oversized_token_answer_is_the_providers_failure() -> None:
    from script_sentinel.oidc import MAX_DOCUMENT_BYTES, ProviderUnavailableError

    login = await _client(TokenEndpoint(200, b"x" * (MAX_DOCUMENT_BYTES + 1)))
    with pytest.raises(ProviderUnavailableError, match="is over"):
        await login.exchange("code-1", "v" * 43, REDIRECT, "n" * 16)
    await login.aclose()
