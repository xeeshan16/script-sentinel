"""The CSP builder over HTTP: suggestion, comparison and checklist."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from script_sentinel.app import create_app
from script_sentinel.config import Settings
from tests.conftest import FixtureSite


@pytest.fixture
def public_client(database_url: str) -> Iterator[TestClient]:
    settings = Settings(database_url=database_url, public_url="https://sentinel.example.test")
    with TestClient(create_app(settings)) as c:
        yield c


def _scanned_shop(client: TestClient, site: FixtureSite, cdn: FixtureSite) -> str:
    vendor = cdn.url("/sdk/pay.js")
    cdn.set("/sdk/pay.js", "pay();", content_type="text/javascript")
    site.set(
        "/checkout",
        f'<script src="{vendor}"></script><script>init();</script>',
        content_security_policy_report_only=f"script-src {cdn.origin}; report-uri /r",
    )
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": [site.origin]})
    client.post("/v1/sites/shop/pages", json={"url": site.url("/checkout"), "payment_page": True})
    assert client.post("/v1/sites/shop/scans").status_code == 201
    for script in client.get("/v1/sites/shop/scripts").json()["scripts"]:
        response = client.post(
            f"/v1/sites/shop/scripts/{script['id']}/approve",
            json={"actor": "test", "justification": "reviewed"},
        )
        assert response.status_code == 200, response.text
    return vendor


def test_suggestion_compare_and_checklist(
    public_client: TestClient, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    client = public_client
    _scanned_shop(client, fixture_site, cdn)
    response = client.get("/v1/sites/shop/csp/suggestion")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["policy"].startswith(f"default-src 'self'; script-src {cdn.origin} 'sha384-")
    assert body["headers"]["Reporting-Endpoints"] == (
        'csp="https://sentinel.example.test/v1/reports/csp/shop"'
    )
    assert body["directives"][1]["sources"][0] == {
        "source": cdn.origin,
        "origin": "inventory",
        "detail": [f"approved: {cdn.url('/sdk/pay.js')}"],
        "reports": 0,
    }
    assert body["warnings"] == []
    narrow = client.get(
        "/v1/sites/shop/csp/suggestion",
        params={"granularity": "url", "page": fixture_site.url("/checkout"), "hours": 24},
    ).json()
    assert cdn.url("/sdk/pay.js") in narrow["policy"]

    compared = client.get(
        "/v1/sites/shop/csp/compare", params={"candidate": "script-src 'self'"}
    ).json()
    assert compared["summary"]["report_only"]["approved_blocked"] == [
        fixture_site.url("/checkout#inline-1")
    ]
    assert compared["summary"]["candidate"]["scripts"] == 2
    assert compared["pages"][0]["scripts"][0]["outcomes"]["suggested"]["outcome"] == "allowed"

    checklist = client.get("/v1/sites/shop/csp/checklist").json()
    assert checklist["ready_to_enforce"] is False
    steps = {s["id"]: s for s in checklist["steps"]}
    assert steps["policy.covers_inventory"]["status"] == "fail"
    assert steps["inventory.authorized"]["status"] == "pass"


def test_errors(client: TestClient) -> None:
    assert client.get("/v1/sites/nope/csp/suggestion").status_code == 404
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": ["https://shop.test"]})
    response = client.get("/v1/sites/shop/csp/suggestion", params={"page": "https://shop.test/x"})
    assert response.status_code == 404
    response = client.get("/v1/sites/shop/csp/checklist", params={"report_uri": "/relative"})
    assert response.status_code == 422
    assert "absolute" in response.json()["detail"]
    response = client.get("/v1/sites/shop/csp/compare", params={"candidate": ";"})
    assert response.status_code == 422
    assert client.get("/v1/sites/shop/csp/suggestion", params={"hours": 0}).status_code == 422
    assert client.get("/v1/sites/shop/csp/suggestion").json()["warnings"][0].startswith("no succ")
