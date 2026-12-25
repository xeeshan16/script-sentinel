from __future__ import annotations

import asyncio
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import APIRouter
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from script_sentinel import auth
from script_sentinel.api import alerts as alerts_api
from script_sentinel.api import authorization as authorization_api
from script_sentinel.api import csp as csp_api
from script_sentinel.api import evidence as evidence_api
from script_sentinel.api import findings as findings_api
from script_sentinel.api import identity as identity_api
from script_sentinel.api import scans as scans_api
from script_sentinel.api import sites as sites_api
from script_sentinel.api.csp import REPORT_PATH
from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import ApiKeyRole

EXAMPLES = Path(__file__).parent.parent / "examples"

# GET endpoints that need more than a reader: webhook URLs can be credentials themselves
# (Slack incoming webhooks are).
ADMIN_READS = {"/v1/webhooks", "/v1/webhooks/{name}"}


def _issue(url: str, name: str, role: ApiKeyRole, *, expires_in: timedelta | None = None) -> str:
    async def main() -> str:
        engine = make_engine(url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                _, token = await auth.create_key(session, name, role, expires_in=expires_in)
                return token
        finally:
            await engine.dispose()

    return asyncio.run(main())


def _revoke(url: str, name: str) -> None:
    async def main() -> None:
        engine = make_engine(url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                await auth.revoke_key(session, name)
        finally:
            await engine.dispose()

    asyncio.run(main())


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _failures(reason: str) -> float:
    return REGISTRY.get_sample_value("sentinel_auth_failures_total", {"reason": reason}) or 0.0


@pytest.fixture
def secured(database_url: str) -> Iterator[TestClient]:
    app = create_app(Settings(database_url=database_url, auth_mode="api_key"))
    with TestClient(app) as client:
        yield client


@pytest.fixture
def tokens(database_url: str) -> dict[str, str]:
    return {role.value: _issue(database_url, role.value, role) for role in ApiKeyRole}


def test_api_key_auth_is_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINEL_AUTH_MODE")
    assert Settings().auth_mode == "api_key"


def _routers() -> list[APIRouter]:
    return [
        module.router
        for module in (
            alerts_api,
            authorization_api,
            csp_api,
            evidence_api,
            findings_api,
            identity_api,
            scans_api,
            sites_api,
        )
    ]


def test_every_v1_route_but_the_collector_declares_a_role(sqlite_url: str) -> None:
    seen = 0
    for router in _routers():
        for route in router.routes:
            assert isinstance(route, APIRoute)
            calls = {getattr(d.call, "__name__", "") for d in route.dependant.dependencies}
            roles = {c.removeprefix("require_") for c in calls if c.startswith("require_")}
            if route.path == REPORT_PATH:
                # Browsers post reports (and send preflights) without credentials.
                assert roles == set(), route.path
                continue
            seen += 1
            assert len(roles) == 1, (route.methods, route.path)
            (role,) = roles
            if route.methods == {"GET"}:
                expected = "admin" if route.path in ADMIN_READS else "reader"
                assert role == expected, route.path
            else:
                assert role in {"operator", "admin"}, (route.methods, route.path)

    # Every /v1 operation the app serves was walked above, and the OpenAPI document marks
    # each one (but the collector) as needing the bearer key.
    spec = create_app(Settings(database_url=sqlite_url)).openapi()
    operations = [
        (path, method, op)
        for path, item in spec["paths"].items()
        if path.startswith("/v1")
        for method, op in item.items()
    ]
    public = [(p, m) for p, m, op in operations if "security" not in op]
    assert public == [(REPORT_PATH, "post")]
    assert len(operations) - 1 == seen
    assert spec["components"]["securitySchemes"]["HTTPBearer"]["scheme"] == "bearer"


def test_requests_without_a_valid_key_are_refused(
    secured: TestClient, database_url: str, tokens: dict[str, str]
) -> None:
    missing = _failures("missing")
    response = secured.get("/v1/sites")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "Authorization: Bearer" in response.json()["detail"]
    assert _failures("missing") == missing + 1

    for header, reason in (
        ("Basic dXNlcjpwYXNz", "malformed"),
        ("Bearer ", "malformed"),
        ("Bearer not-a-key", "malformed"),
        (f"Bearer sst_{'0' * 12}_{'a' * 43}", "unknown"),
    ):
        before = _failures(reason)
        response = secured.get("/v1/sites", headers={"Authorization": header})
        assert response.status_code == 401, header
        assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'
        assert _failures(reason) == before + 1

    _revoke(database_url, "reader")
    response = secured.get("/v1/sites", headers=_bearer(tokens["reader"]))
    assert (response.status_code, response.json()["detail"]) == (401, "the API key was revoked")

    expired = _issue(database_url, "brief", ApiKeyRole.READER, expires_in=timedelta(microseconds=1))
    response = secured.get("/v1/sites", headers=_bearer(expired))
    assert (response.status_code, response.json()["detail"]) == (401, "the API key has expired")


def test_roles_gate_what_a_key_may_do(secured: TestClient, tokens: dict[str, str]) -> None:
    reader, operator, admin = (_bearer(tokens[r]) for r in ("reader", "operator", "admin"))
    site = {"name": "shop", "allowed_origins": ["https://shop.example.com"]}

    forbidden = _failures("forbidden")
    response = secured.post("/v1/sites", json=site, headers=operator)
    assert response.status_code == 403
    assert response.json()["detail"] == (
        "the API key 'operator' has the operator role; this needs admin"
    )
    assert _failures("forbidden") == forbidden + 1
    assert secured.post("/v1/sites", json=site, headers=admin).status_code == 201

    assert secured.get("/v1/sites/shop", headers=reader).status_code == 200
    assert secured.post("/v1/sites/shop/schedule/pause", headers=reader).status_code == 403
    paused = secured.post("/v1/sites/shop/schedule/pause", headers=operator)
    assert (paused.status_code, paused.json()["paused"]) == (200, True)
    # Webhook URLs can be secrets: listing them needs an admin.
    assert secured.get("/v1/webhooks", headers=operator).status_code == 403
    assert secured.get("/v1/webhooks", headers=admin).json() == {"webhooks": []}


def test_the_audit_trail_records_the_key_as_the_actor(
    secured: TestClient, tokens: dict[str, str]
) -> None:
    admin = _bearer(tokens["admin"])
    secured.post(
        "/v1/sites",
        json={"name": "shop", "allowed_origins": ["https://shop.example.com"]},
        headers=admin,
    )
    policy = {"kind": "origin", "match": "https://js.psp.example", "justification": "PSP."}
    created = secured.post("/v1/sites/shop/policies", json=policy, headers=admin)
    assert created.status_code == 201, created.text
    # Naming the key itself is fine; naming someone else isn't.
    again = {**policy, "match": "https://cdn.psp.example", "actor": "admin"}
    assert secured.post("/v1/sites/shop/policies", json=again, headers=admin).status_code == 201
    spoofed = {**policy, "match": "https://x.psp.example", "actor": "alice"}
    response = secured.post("/v1/sites/shop/policies", json=spoofed, headers=admin)
    assert response.status_code == 422
    assert response.json()["detail"].startswith("the actor is the API key's name ('admin')")

    policy_id = created.json()["policy"]["id"]
    response = secured.delete(
        f"/v1/sites/shop/policies/{policy_id}",
        params={"reason": "Moved.", "actor": "alice"},
        headers=admin,
    )
    assert response.status_code == 422
    response = secured.delete(
        f"/v1/sites/shop/policies/{policy_id}", params={"reason": "Moved."}, headers=admin
    )
    assert response.status_code == 200, response.text

    events = secured.get("/v1/sites/shop/audit", headers=admin).json()["events"]
    assert [(e["action"], e["actor"]) for e in events] == [
        ("policy.removed", "admin"),
        ("policy.created", "admin"),
        ("policy.created", "admin"),
    ]


def test_with_auth_off_the_request_names_the_actor(client: TestClient) -> None:
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": ["https://shop.example.com"]})
    policy = {"kind": "origin", "match": "https://js.psp.example", "justification": "PSP."}
    response = client.post("/v1/sites/shop/policies", json=policy)
    assert response.status_code == 422
    assert response.json()["detail"] == "actor is required when SENTINEL_AUTH_MODE is off"
    response = client.post("/v1/sites/shop/policies", json={**policy, "actor": "alice"})
    assert response.status_code == 201
    events = client.get("/v1/sites/shop/audit").json()["events"]
    assert events[0]["actor"] == "alice"


def test_the_collector_probes_and_metrics_need_no_key(
    secured: TestClient, tokens: dict[str, str]
) -> None:
    secured.post(
        "/v1/sites",
        json={"name": "shop", "allowed_origins": ["https://shop.example.com"]},
        headers=_bearer(tokens["admin"]),
    )
    report = (EXAMPLES / "csp-reports" / "report-uri.json").read_bytes()
    response = secured.post(
        "/v1/reports/csp/shop", content=report, headers={"content-type": "application/csp-report"}
    )
    assert response.status_code == 202, response.text
    preflight = secured.options(
        "/v1/reports/csp/shop",
        headers={"Origin": "https://shop.example.com", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 204
    assert secured.get("/healthz").status_code == 200
    assert secured.get("/readyz").status_code == 200
    assert secured.get("/metrics").status_code == 200
    # The violations the report produced are behind the key.
    assert secured.get("/v1/sites/shop/csp/violations").status_code == 401


def test_a_used_key_shows_when_it_was_last_used(
    secured: TestClient, database_url: str, tokens: dict[str, str]
) -> None:
    assert secured.get("/v1/sites", headers=_bearer(tokens["reader"])).status_code == 200

    async def used() -> dict[str, bool]:
        engine = make_engine(database_url)
        try:
            async with make_sessionmaker(engine)() as session:
                return {k.name: k.last_used_at is not None for k in await auth.list_keys(session)}
        finally:
            await engine.dispose()

    assert asyncio.run(used()) == {"admin": False, "operator": False, "reader": True}


def test_repeated_failures_from_one_address_are_throttled(
    database_url: str, tokens: dict[str, str]
) -> None:
    settings = Settings(
        database_url=database_url,
        auth_mode="api_key",
        auth_failure_burst=3,
        auth_failures_per_minute=0.001,
    )
    bad = {"Authorization": f"Bearer sst_{'0' * 12}_{'a' * 43}"}
    with TestClient(create_app(settings)) as client:
        # A request without a key is a misconfigured client, not a guess: not counted.
        for _ in range(5):
            assert client.get("/v1/sites").status_code == 401
        for header in (bad, {"Authorization": "Basic x"}, bad):
            assert client.get("/v1/sites", headers=header).status_code == 401
        throttled = _failures("throttled")
        unknown = _failures("unknown")
        response = client.get("/v1/sites", headers=bad)
        assert response.status_code == 429
        assert response.json()["detail"].startswith("too many failed API key attempts")
        assert int(response.headers["retry-after"]) > 0
        # Refused before the key is looked up, so a working key from there waits too.
        assert client.get("/v1/sites", headers=_bearer(tokens["reader"])).status_code == 429
        assert (_failures("throttled"), _failures("unknown")) == (throttled + 2, unknown)

    # Another address is unaffected (TestClient lets the client address be set).
    with TestClient(create_app(settings), client=("203.0.113.9", 50000)) as other:
        assert other.get("/v1/sites", headers=_bearer(tokens["reader"])).status_code == 200


def test_the_throttle_can_be_turned_off(database_url: str) -> None:
    settings = Settings(database_url=database_url, auth_mode="api_key", auth_failure_burst=0)
    bad = {"Authorization": f"Bearer sst_{'0' * 12}_{'a' * 43}"}
    with TestClient(create_app(settings)) as client:
        assert client.app.state.auth_throttle is None  # type: ignore[attr-defined]
        assert all(client.get("/v1/sites", headers=bad).status_code == 401 for _ in range(30))


def test_a_valid_key_never_charges_the_throttle(
    secured: TestClient, tokens: dict[str, str]
) -> None:
    for _ in range(40):
        assert secured.get("/v1/sites", headers=_bearer(tokens["reader"])).status_code == 200
    # A key without the role is refused (403) but is not a failed attempt either.
    for _ in range(25):
        assert (
            secured.post("/v1/sites", json={}, headers=_bearer(tokens["reader"])).status_code == 403
        )
    assert len(secured.app.state.auth_throttle) == 0  # type: ignore[attr-defined]
