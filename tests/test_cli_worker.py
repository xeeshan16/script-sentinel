from __future__ import annotations

import asyncio
import json
import signal
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from typer.testing import CliRunner

from script_sentinel import webhooks
from script_sentinel.cli import _print_tick, app
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.db.models import ScanStatus, Site
from script_sentinel.worker import ScanRun, TickStats
from tests.conftest import FixtureSite
from tests.test_webhooks import receiver_mod

runner = CliRunner()


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


@pytest.fixture
def url(sqlite_url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("SENTINEL_DATABASE_URL", sqlite_url)
    return sqlite_url


def _shop(site: FixtureSite) -> None:
    assert (
        _invoke("sites", "add", "shop", "--origin", site.origin, "--interval-hours", "12")[0] == 0
    )
    assert _invoke("pages", "add", "shop", site.url("/checkout"), "--payment")[0] == 0


def test_schedule_commands(url: str, fixture_site: FixtureSite) -> None:
    assert _invoke("schedule", "list") == (0, "no sites; add one with: sentinel sites add --help\n")
    _shop(fixture_site)
    _invoke("sites", "add", "blog", "--origin", "https://blog.test")
    code, out = _invoke("schedule", "list")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].startswith("blog ")
    assert "no pages" in lines[0]
    assert "due now (never scanned)" in lines[1]
    assert "last ok never" in lines[1]

    code, out = _invoke("schedule", "pause", "shop")
    assert (code, "paused" in out) == (0, True)
    code, out = _invoke("schedule", "resume", "shop", "--json")
    assert json.loads(out)["paused"] is False
    code, out = _invoke("schedule", "run-now", "shop", "--json")
    view = json.loads(out)
    assert (view["site"], view["interval_hours"], view["has_pages"]) == ("shop", 12, True)
    assert view["next_run_at"] is not None
    code, out = _invoke("schedule", "run-now", "nope")
    assert code == 1
    assert "site 'nope' not found" in out


def test_webhook_commands(url: str) -> None:
    assert _invoke("webhooks", "list") == (
        0,
        "no webhooks; add one with: sentinel webhooks add NAME URL\n",
    )
    code, out = _invoke(
        "webhooks", "add", "ops", "https://hooks.test/a", "--format", "slack",
        "--event", "scan.failed", "--min-severity", "high",
    )  # fmt: skip
    assert code == 0, out
    first, second, third = out.splitlines()
    assert first.startswith("ops ")
    assert "slack" in first
    assert ">= high" in first
    assert "(all sites)" in first
    assert second.strip().startswith("events: scan.failed  secret: whsec_")
    secret = third.rsplit(" ", 1)[1]
    assert webhooks.secret_key(secret)
    assert third.startswith("secret (store it now; it is not shown again): ")

    code, out = _invoke("webhooks", "list", "--json")
    (listed,) = json.loads(out)
    assert "secret" not in listed
    assert listed["secret_hint"] == webhooks.secret_hint(secret)

    code, out = _invoke("webhooks", "update", "ops", "--disable", "--json")
    assert json.loads(out)["enabled"] is False
    code, out = _invoke(
        "webhooks", "update", "ops", "--enable", "--endpoint", "https://hooks.test/b"
    )
    assert (code, "enabled" in out, "https://hooks.test/b" in out) == (0, True, True)
    code, out = _invoke("webhooks", "rotate-secret", "ops")
    assert code == 0
    assert out.rsplit(" ", 1)[1].strip() != secret

    code, out = _invoke("webhooks", "add", "ops", "https://hooks.test/a")
    assert code == 1
    assert "already exists" in out
    code, out = _invoke("webhooks", "add", "bad", "ftp://x.test/")
    assert code == 2
    assert _invoke("webhooks", "remove", "ops") == (0, "removed webhook ops\n")
    assert _invoke("webhooks", "remove", "ops")[0] == 1


def test_webhook_commands_refuse_private_addresses_with_the_guard_on(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_BLOCK_PRIVATE_ADDRESSES", "true")
    code, out = _invoke("webhooks", "add", "local", "http://127.0.0.1:9/hook")
    assert code == 2
    assert "webhook URL refused" in out
    assert "non-public address (127.0.0.1)" in out
    assert _invoke("webhooks", "add", "ops", "https://hooks.test/a")[0] == 0
    code, out = _invoke("webhooks", "update", "ops", "--endpoint", "http://127.0.0.1:9/")
    assert code == 2
    assert "webhook URL refused" in out
    assert _invoke("webhooks", "update", "ops", "--disable")[0] == 0


def test_worker_once_delivers_a_signed_test_message(
    url: str, fixture_site: FixtureSite, tmp_path: Path
) -> None:
    fixture_site.page("/checkout", "<html><script>pay()</script></html>")
    _shop(fixture_site)
    receiver = receiver_mod.Receiver("whsec_placeholder")
    with receiver_mod.start(receiver) as hook_url:
        code, out = _invoke("webhooks", "add", "ops", hook_url, "--site", "shop", "--json")
        created = json.loads(out)
        assert created["site"] == "shop"
        receiver.secret = created["secret"]
        code, out = _invoke("webhooks", "test", "ops")
        assert out.startswith("queued test event ")

        code, out = _invoke("worker", "--once")
        assert code == 0, out
        lines = out.splitlines()
        assert lines[0].startswith("shop: scanned (completed scan ")
        assert lines[0].endswith(", 0 findings)")
        assert lines[1] == "webhooks: 1 delivered, 0 to retry, 0 failed"

        # Nothing is due now; JSON shows an empty tick.
        code, out = _invoke("worker", "--once", "--json")
        assert json.loads(out) == {
            "scans": [],
            "deliveries": {"claimed": 0, "delivered": 0, "retrying": 0, "failed": 0, "errors": []},
        }
    (got,) = receiver.received
    assert got["verified"]
    assert got["payload"]["type"] == "webhook.test"

    code, out = _invoke("webhooks", "deliveries")
    assert "delivered" in out
    assert "webhook.test" in out
    assert "HTTP 204" in out
    code, out = _invoke("webhooks", "deliveries", "ops", "--status", "delivered", "--json")
    (delivery,) = json.loads(out)
    assert (delivery["status"], delivery["attempts"], delivery["next_attempt_at"]) == (
        "delivered",
        1,
        None,
    )
    assert _invoke("webhooks", "deliveries", "--status", "failed") == (0, "no deliveries\n")
    code, out = _invoke("webhooks", "retry", delivery["id"])
    assert code == 1
    assert "already delivered" in out
    assert _invoke("webhooks", "retry", "nope")[0] == 2

    code, out = _invoke("alerts", "list")
    assert "webhook.test" in out
    assert "(to 1 webhook)" in out
    code, out = _invoke("alerts", "list", "--site", "shop", "--kind", "webhook.test", "--json")
    (alert,) = json.loads(out)
    assert (alert["kind"], alert["deliveries"], alert["site"]) == ("webhook.test", 1, "shop")
    assert _invoke("alerts", "list", "--kind", "scan.failed") == (0, "no alerts\n")


def test_worker_reports_failures_and_retries(
    url: str, fixture_site: FixtureSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_SCAN_FAILURE_ALERT_AFTER", "1")
    fixture_site.set("/checkout", "down", status=503)
    _shop(fixture_site)
    _invoke("webhooks", "add", "ops", "http://127.0.0.1:9/unreachable")
    code, out = _invoke("worker", "--once")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].startswith("shop: failed (failed scan ")
    assert lines[0].endswith(f"{fixture_site.url('/checkout')}: http_error 503")
    assert lines[1] == "webhooks: 0 delivered, 1 to retry, 0 failed"
    code, out = _invoke("schedule", "list")
    assert "[1 failed in a row]" in out
    assert "last error: no page could be inventoried" in out
    code, out = _invoke("webhooks", "deliveries")
    assert "pending" in out
    assert "ConnectError" in out
    code, out = _invoke("alerts", "list", "--json")
    (alert,) = json.loads(out)
    assert (alert["kind"], alert["summary"]) == ("scan.failed", "the scheduled scan of shop failed")


def test_worker_runs_until_signalled(url: str) -> None:
    timer = threading.Timer(0.5, lambda: signal.raise_signal(signal.SIGTERM))
    timer.start()
    started = time.monotonic()
    try:
        code, out = _invoke("worker", "--poll", "0.1")
    finally:
        timer.cancel()
    assert code == 0, out
    assert out == ""
    assert time.monotonic() - started < 10


def test_print_tick_hides_skipped_and_locked_sites(capsys: pytest.CaptureFixture[str]) -> None:
    scan_id = uuid.UUID(int=7)
    stats = TickStats(
        scans=[
            ScanRun("a", "locked"),
            ScanRun("b", "skipped", error="site 'b' not found"),
            ScanRun("c", "scanned", scan_id, ScanStatus.PARTIAL, findings=1),
            ScanRun("d", "error", error="RuntimeError: boom"),
        ]
    )
    _print_tick(stats, as_json=False)
    assert capsys.readouterr().out.splitlines() == [
        f"c: scanned (partial scan {scan_id}, 1 finding)",
        "d: error: RuntimeError: boom",
    ]
    _print_tick(stats, as_json=True)
    scans = json.loads(capsys.readouterr().out)["scans"]
    assert scans[2] == {
        "site": "c",
        "outcome": "scanned",
        "scan_id": str(scan_id),
        "status": "partial",
        "findings": 1,
        "error": None,
    }


def test_more_listing_paths(url: str, fixture_site: FixtureSite) -> None:
    _shop(fixture_site)
    out = _invoke("schedule", "list", "--json")[1]
    (view,) = json.loads(out)
    assert (view["site"], view["next_run_at"], view["overdue"]) == ("shop", None, False)
    _invoke("webhooks", "add", "scoped", "https://h.test/", "--site", "shop")
    out = _invoke("webhooks", "list")[1]
    assert "shop  https://h.test/" in out
    out = _invoke("webhooks", "test", "scoped", "--json")[1]
    assert json.loads(out)["webhook"] == "scoped"
    out = _invoke("webhooks", "deliveries", "--json")[1]
    (delivery,) = json.loads(out)
    assert _invoke("webhooks", "retry", delivery["id"]) == (
        0,
        f"delivery {delivery['id']} queued again\n",
    )


def test_schedule_list_flags_overdue_sites(url: str, fixture_site: FixtureSite) -> None:
    _shop(fixture_site)

    async def age() -> None:
        engine = make_engine(url)
        try:
            async with make_sessionmaker(engine)() as session, session.begin():
                site = (await session.scalars(select(Site))).one()
                site.created_at -= timedelta(days=8)
        finally:
            await engine.dispose()

    asyncio.run(age())
    out = _invoke("schedule", "list")[1]
    assert "[OVERDUE: no successful scan in 7 days]" in out
