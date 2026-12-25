"""Site-scoped API keys: what a key limited to some sites can reach through the API."""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Iterator

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from script_sentinel import auth
from script_sentinel.api import alerts as alerts_api
from script_sentinel.api import authorization as authorization_api
from script_sentinel.api import csp as csp_api
from script_sentinel.api import evidence as evidence_api
from script_sentinel.api import findings as findings_api
from script_sentinel.api import identity as identity_api
from script_sentinel.api import scans as scans_api
from script_sentinel.api import sites as sites_api
from script_sentinel.api.auth import SITE_FILTERED, SITE_ROUTES
from script_sentinel.api.csp import REPORT_PATH
from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import ApiKeyRole
from tests.conftest import FixtureSite

WIDGET = b"(function(){window.q=[];q.push('load');})();"


def _issue(url: str, name: str, role: ApiKeyRole, sites: list[str] | None = None) -> str:
    async def main() -> str:
        engine = make_engine(url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                _, token = await auth.create_key(session, name, role, sites=sites)
                return token
        finally:
            await engine.dispose()

    return asyncio.run(main())


def _rescope(url: str, name: str, sites: list[str] | None) -> None:
    async def main() -> None:
        engine = make_engine(url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                await auth.set_key_sites(session, name, sites)
        finally:
            await engine.dispose()

    asyncio.run(main())


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def secured(database_url: str) -> Iterator[TestClient]:
    app = create_app(Settings(database_url=database_url, auth_mode="api_key"))
    with TestClient(app) as client:
        yield client


def _routes() -> list[tuple[str, str]]:
    routers = (alerts_api, authorization_api, csp_api, evidence_api, findings_api, identity_api)
    return sorted(
        (method, route.path)
        for module in (*routers, scans_api, sites_api)
        for route in module.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    )


def test_every_site_filtered_route_exists() -> None:
    assert set(_routes()) >= SITE_FILTERED


def test_a_scoped_key_is_refused_on_every_route_that_spans_all_sites(
    secured: TestClient, database_url: str
) -> None:
    # Admin, so the role never refuses first: a 403 here is the scope.
    secured.post(
        "/v1/sites",
        json={"name": "shop", "allowed_origins": ["https://shop.example.com"]},
        headers=_bearer(_issue(database_url, "ops", ApiKeyRole.ADMIN)),
    )
    team = _bearer(_issue(database_url, "team", ApiKeyRole.ADMIN, ["shop"]))
    spanning = [
        (m, p)
        for m, p in _routes()
        if p != REPORT_PATH
        and (m, p) not in SITE_FILTERED
        and p != SITE_ROUTES
        and not p.startswith(SITE_ROUTES + "/")
    ]
    assert ("POST", "/v1/sites") in spanning
    assert ("GET", "/v1/webhooks") in spanning
    for method, path in spanning:
        url = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), path)
        response = secured.request(method, url, headers=team, json={})
        assert response.status_code == 403, (method, path, response.text)
        assert "is limited to some sites" in response.json()["detail"]


def _blog_with_findings(
    client: TestClient, headers: dict[str, str], site: FixtureSite, cdn: FixtureSite
) -> tuple[str, str]:
    """A 'blog' site whose vendor script changed between two scans: (scan id, finding id)."""
    vendor = cdn.url("/sdk/widget.js")
    cdn.set("/sdk/widget.js", WIDGET, content_type="text/javascript")
    site.page("/", f'<script src="{vendor}"></script>')
    client.post(
        "/v1/sites", json={"name": "blog", "allowed_origins": [site.origin]}, headers=headers
    )
    client.post("/v1/sites/blog/pages", json={"url": site.url("/")}, headers=headers)
    assert client.post("/v1/sites/blog/scans", headers=headers).status_code == 201
    cdn.set("/sdk/widget.js", WIDGET + b"new Image();", content_type="text/javascript")
    scan = client.post("/v1/sites/blog/scans", headers=headers).json()
    assert scan["findings_new"] == 1, scan
    return scan["id"], scan["findings"][0]["id"]


def test_a_scoped_key_reaches_only_its_sites(
    secured: TestClient, database_url: str, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    ops = _bearer(_issue(database_url, "ops", ApiKeyRole.ADMIN))
    secured.post(
        "/v1/sites",
        json={"name": "shop", "allowed_origins": ["https://shop.example.com"]},
        headers=ops,
    )
    scan_id, finding_id = _blog_with_findings(secured, ops, fixture_site, cdn)
    team = _bearer(_issue(database_url, "shop-team", ApiKeyRole.ADMIN, ["shop"]))

    # Its own site works, with every role-allowed operation.
    assert secured.get("/v1/sites/shop", headers=team).status_code == 200
    paused = secured.post("/v1/sites/shop/schedule/pause", headers=team)
    assert (paused.status_code, paused.json()["paused"]) == (200, True)
    policy = {"kind": "origin", "match": "https://js.psp.example", "justification": "PSP."}
    assert secured.post("/v1/sites/shop/policies", json=policy, headers=team).status_code == 201

    # Another site looks exactly like one that doesn't exist.
    missing = secured.get("/v1/sites/nope", headers=team)
    hidden = secured.get("/v1/sites/blog", headers=team)
    assert (hidden.status_code, hidden.json()) == (404, {"detail": "site 'blog' not found"})
    assert missing.status_code == 404
    for path in ("/findings", "/scripts", "/audit", "/evidence", "/csp/violations"):
        assert secured.get(f"/v1/sites/blog{path}", headers=team).status_code == 404, path
    assert secured.delete("/v1/sites/blog", headers=team).status_code == 404
    assert secured.post("/v1/sites/blog/scans", headers=team).status_code == 404

    # So does an object of another site, named by id, and changing it changes nothing.
    response = secured.get(f"/v1/scans/{scan_id}", headers=team)
    assert response.json() == {"detail": f"scan {scan_id} not found"}
    response = secured.get(f"/v1/findings/{finding_id}", headers=team)
    assert response.json() == {"detail": f"finding {finding_id} not found"}
    for action in ("acknowledge", "resolve", "reopen"):
        response = secured.post(
            f"/v1/findings/{finding_id}/{action}", json={"note": "done"}, headers=team
        )
        assert response.status_code == 404, action
    assert secured.post(f"/v1/findings/{finding_id}/explain", headers=team).status_code == 404
    assert secured.get(f"/v1/findings/{finding_id}", headers=ops).json()["status"] == "open"
    assert secured.get(f"/v1/scans/{scan_id}", headers=ops).status_code == 200

    # Lists that span sites show only its sites.
    assert [s["name"] for s in secured.get("/v1/sites", headers=team).json()["sites"]] == ["shop"]
    assert [s["site"] for s in secured.get("/v1/schedules", headers=team).json()["schedules"]] == [
        "shop"
    ]
    assert secured.get("/v1/alerts", headers=ops).json()["alerts"] != []
    assert secured.get("/v1/alerts", headers=team).json()["alerts"] == []
    assert secured.get("/v1/alerts", params={"site": "blog"}, headers=team).status_code == 404
    assert secured.get("/v1/alerts", params={"site": "shop"}, headers=team).status_code == 200

    # A new scope applies from the next request.
    _rescope(database_url, "shop-team", ["blog"])
    detail = secured.get(f"/v1/findings/{finding_id}", headers=team)
    assert (detail.status_code, detail.json()["site"]) == (200, "blog")
    acked = secured.post(f"/v1/findings/{finding_id}/acknowledge", json={}, headers=team)
    assert (acked.status_code, acked.json()["status"]) == (200, "acknowledged")
    assert secured.post(f"/v1/findings/{finding_id}/explain", headers=team).status_code == 200
    assert [a["site"] for a in secured.get("/v1/alerts", headers=team).json()["alerts"]] == ["blog"]
    assert secured.get("/v1/sites/shop", headers=team).status_code == 404


def test_a_scoped_key_whose_sites_are_gone_reaches_nothing(
    secured: TestClient, database_url: str
) -> None:
    ops = _bearer(_issue(database_url, "ops", ApiKeyRole.ADMIN))
    for name in ("shop", "blog"):
        secured.post(
            "/v1/sites",
            json={"name": name, "allowed_origins": [f"https://{name}.example.com"]},
            headers=ops,
        )
    team = _bearer(_issue(database_url, "team", ApiKeyRole.ADMIN, ["shop"]))
    assert secured.delete("/v1/sites/shop", headers=team).status_code == 204
    # Not "every site": the key keeps its (now empty) scope.
    assert secured.get("/v1/sites", headers=team).json() == {"sites": []}
    assert secured.get("/v1/schedules", headers=team).json() == {"schedules": []}
    assert secured.get("/v1/sites/blog", headers=team).status_code == 404
    # Re-creating a site of the same name doesn't bring the key back to it.
    secured.post(
        "/v1/sites",
        json={"name": "shop", "allowed_origins": ["https://shop.example.com"]},
        headers=ops,
    )
    assert secured.get("/v1/sites/shop", headers=team).status_code == 404
