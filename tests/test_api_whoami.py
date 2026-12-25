"""``GET /v1/whoami``: the caller's actor, kind, roles and expiry."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.db.models import ApiKeyRole
from tests.test_api_auth import _bearer, _issue
from tests.test_api_key_scopes import _issue as _issue_scoped
from tests.test_oidc import Provider, _settings, token


@pytest.fixture
def secured(database_url: str) -> Iterator[TestClient]:
    app = create_app(Settings(database_url=database_url, auth_mode="api_key"))
    with TestClient(app) as client:
        yield client


def test_a_key_is_named_with_its_role_on_every_site(secured: TestClient, database_url: str) -> None:
    for role in ApiKeyRole:
        key = _issue(database_url, f"{role.value}-key", role)
        response = secured.get("/v1/whoami", headers=_bearer(key))
        assert response.status_code == 200, response.text
        assert response.json() == {
            "actor": f"{role.value}-key",
            "kind": "api_key",
            "roles": [{"role": role.value, "site": None}],
            "expires_at": None,
        }


def test_a_key_that_expires_says_when(secured: TestClient, database_url: str) -> None:
    key = _issue(database_url, "brief", ApiKeyRole.READER, expires_in=timedelta(hours=2))
    expires = secured.get("/v1/whoami", headers=_bearer(key)).json()["expires_at"]
    left = datetime.fromisoformat(expires) - datetime.now(UTC)
    assert timedelta(hours=1, minutes=59) < left <= timedelta(hours=2)


def test_a_scoped_key_sees_its_own_sites_only(secured: TestClient, database_url: str) -> None:
    admin = _bearer(_issue(database_url, "root", ApiKeyRole.ADMIN))
    for name in ("shop", "blog", "docs"):
        site = {"name": name, "allowed_origins": [f"https://{name}.example.com"]}
        assert secured.post("/v1/sites", json=site, headers=admin).status_code == 201
    scoped = _issue_scoped(database_url, "shop-ops", ApiKeyRole.OPERATOR, ["shop", "blog"])
    response = secured.get("/v1/whoami", headers=_bearer(scoped))
    assert response.status_code == 200, response.text
    assert response.json()["roles"] == [
        {"role": "operator", "site": "blog"},
        {"role": "operator", "site": "shop"},
    ]


def test_without_a_key_it_is_refused_like_any_endpoint(secured: TestClient) -> None:
    assert secured.get("/v1/whoami").status_code == 401
    assert secured.get("/v1/whoami", headers=_bearer("sst_nope")).status_code == 401


def test_with_auth_off_everyone_is_an_anonymous_admin(client: TestClient) -> None:
    assert client.get("/v1/whoami").json() == {
        "actor": None,
        "kind": "anonymous",
        "roles": [{"role": "admin", "site": None}],
        "expires_at": None,
    }


@pytest.fixture
def people(database_url: str) -> Iterator[TestClient]:
    provider = Provider()
    with TestClient(create_app(_settings(database_url=database_url),
                               oidc_transport=provider.transport)) as client:  # fmt: skip
        yield client


def test_a_person_gets_every_grant_their_groups_give(people: TestClient) -> None:
    expires = int(datetime.now(UTC).timestamp()) + 900
    team = _bearer(token(groups=["shop-team", "chess"], exp=expires))
    response = people.get("/v1/whoami", headers=team)
    assert response.status_code == 200, response.text
    assert response.json() == {
        "actor": "oidc:alice@example.com",
        "kind": "person",
        "roles": [{"role": "operator", "site": "shop"}, {"role": "reader", "site": "blog"}],
        "expires_at": datetime.fromtimestamp(expires, UTC).isoformat().replace("+00:00", "Z"),
    }
    admins = people.get("/v1/whoami", headers=_bearer(token(groups=["sec-admins"]))).json()
    assert admins["roles"] == [{"role": "admin", "site": None}]


def test_a_person_without_any_role_is_told_so(people: TestClient) -> None:
    response = people.get("/v1/whoami", headers=_bearer(token(groups=["chess"])))
    assert response.status_code == 403
    assert "has these roles: none" in response.json()["detail"]
