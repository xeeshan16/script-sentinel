from __future__ import annotations

from fastapi.testclient import TestClient

from script_sentinel import webhooks
from script_sentinel.app import create_app
from script_sentinel.config import Settings
from tests.conftest import FixtureSite


def _shop(client: TestClient, site: FixtureSite) -> None:
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": [site.origin]})
    client.post("/v1/sites/shop/pages", json={"url": site.url("/"), "payment_page": True})


def test_schedules(client: TestClient, fixture_site: FixtureSite) -> None:
    _shop(client, fixture_site)
    client.post("/v1/sites", json={"name": "blog", "allowed_origins": ["https://blog.test"]})
    body = client.get("/v1/schedules").json()
    assert [s["site"] for s in body["schedules"]] == ["blog", "shop"]
    shop = body["schedules"][1]
    assert shop["next_run_at"] is None  # never scanned: due now
    assert (shop["interval_hours"], shop["has_pages"], shop["overdue"]) == (24, True, False)
    assert body["schedules"][0]["has_pages"] is False

    fixture_site.page("/", "<html><script>1</script></html>")
    scan = client.post("/v1/sites/shop/scans").json()
    view = client.get("/v1/sites/shop/schedule").json()
    assert view["last_scan_id"] == scan["id"]
    assert view["last_success_at"] == scan["started_at"]
    assert view["next_run_at"] is not None

    paused = client.post("/v1/sites/shop/schedule/pause").json()
    assert paused["paused"] is True
    assert client.post("/v1/sites/shop/schedule/resume").json()["paused"] is False
    hurried = client.post("/v1/sites/shop/schedule/run-now").json()
    assert hurried["next_run_at"] < view["next_run_at"]
    assert client.get("/v1/sites/nope/schedule").status_code == 404
    assert client.post("/v1/sites/nope/schedule/pause").status_code == 404


def test_webhook_lifecycle(client: TestClient, fixture_site: FixtureSite) -> None:
    _shop(client, fixture_site)
    response = client.post(
        "/v1/webhooks",
        json={
            "name": "ops",
            "url": "https://hooks.test/a",
            "site": "shop",
            "events": ["findings.raised"],
            "min_severity": "low",
            "format": "slack",
        },
    )
    assert response.status_code == 201, response.text
    created = response.json()
    assert webhooks.secret_key(created["secret"])
    assert created["secret_hint"] == webhooks.secret_hint(created["secret"])
    assert (created["site"], created["format"], created["min_severity"]) == ("shop", "slack", "low")

    listed = client.get("/v1/webhooks").json()["webhooks"]
    assert [h["name"] for h in listed] == ["ops"]
    assert "secret" not in listed[0]
    assert "secret" not in client.get("/v1/webhooks/ops").json()

    defaults = client.post("/v1/webhooks", json={"name": "all", "url": "https://h.test/"}).json()
    assert defaults["events"] == ["findings.raised", "scan.failed", "scan.recovered"]
    assert (defaults["site"], defaults["format"], defaults["min_severity"]) == (
        None,
        "json",
        "medium",
    )

    patched = client.patch("/v1/webhooks/ops", json={"enabled": False, "format": "json"}).json()
    assert (patched["enabled"], patched["format"]) == (False, "json")
    rotated = client.post("/v1/webhooks/ops/rotate-secret").json()
    assert rotated["secret"] != created["secret"]

    test = client.post("/v1/webhooks/ops/test")
    assert test.status_code == 202
    deliveries = client.get("/v1/webhooks/ops/deliveries").json()["deliveries"]
    assert len(deliveries) == 1
    delivery = deliveries[0]
    assert (delivery["event"], delivery["status"], delivery["attempts"]) == (
        "webhook.test",
        "pending",
        0,
    )
    assert delivery["event_id"] == test.json()["event_id"]
    assert delivery["next_attempt_at"] is not None
    assert client.get("/v1/webhooks/ops/deliveries?status=failed").json() == {"deliveries": []}
    retried = client.post(f"/v1/deliveries/{delivery['id']}/retry")
    assert retried.status_code == 200
    assert retried.json()["status"] == "pending"

    alerts = client.get("/v1/alerts").json()["alerts"]
    assert [(a["kind"], a["deliveries"], a["site"]) for a in alerts] == [
        ("webhook.test", 1, "shop")
    ]
    assert client.get("/v1/alerts?site=shop&kind=scan.failed").json() == {"alerts": []}
    assert client.get("/v1/alerts?site=nope").status_code == 404

    assert client.delete("/v1/webhooks/ops").status_code == 204
    assert client.get("/v1/webhooks/ops").status_code == 404
    # The alert outlives the webhook.
    assert client.get("/v1/alerts").json()["alerts"][0]["deliveries"] == 0


def test_webhook_errors(client: TestClient) -> None:
    def create(**body: object) -> int:
        response = client.post("/v1/webhooks", json={"name": "x", "url": "https://h.test/", **body})
        return int(response.status_code)

    assert create(url="ftp://h.test/") == 422
    assert create(events=["nope"]) == 422
    assert create(site="nope") == 404
    assert create(extra=1) == 422
    assert create() == 201
    assert create() == 409
    assert client.patch("/v1/webhooks/nope", json={}).status_code == 404
    assert client.patch("/v1/webhooks/x", json={"url": "nope"}).status_code == 422
    assert client.patch("/v1/webhooks/x", json={"url": "https://h.test:99999/"}).status_code == 422
    assert client.post("/v1/webhooks/nope/test").status_code == 404
    assert client.get("/v1/webhooks/nope/deliveries").status_code == 404
    missing = "/v1/deliveries/00000000-0000-0000-0000-000000000000/retry"
    assert client.post(missing).status_code == 404


def test_webhooks_on_private_addresses_are_refused_with_the_guard_on(database_url: str) -> None:
    settings = Settings(database_url=database_url, block_private_addresses=True)
    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/v1/webhooks", json={"name": "local", "url": "http://127.0.0.1:9/hook"}
        )
        assert response.status_code == 422
        assert response.json()["detail"].startswith("webhook URL refused: refused to connect")
        assert "SENTINEL_PRIVATE_ADDRESS_ALLOWLIST" in response.json()["detail"]
        # .test names never resolve; they are accepted and checked again on delivery.
        created = client.post("/v1/webhooks", json={"name": "ops", "url": "https://h.test/"})
        assert created.status_code == 201, created.text
        moved = client.patch("/v1/webhooks/ops", json={"url": "http://[::1]:9/hook"})
        assert moved.status_code == 422
        assert "non-public address (::1)" in moved.json()["detail"]
        assert client.get("/v1/webhooks/ops").json()["url"] == "https://h.test/"

    allowed = Settings(
        database_url=database_url,
        block_private_addresses=True,
        private_address_allowlist="127.0.0.0/8",
    )
    with TestClient(create_app(allowed)) as client:
        response = client.post(
            "/v1/webhooks", json={"name": "local", "url": "http://127.0.0.1:9/hook"}
        )
        assert response.status_code == 201, response.text
