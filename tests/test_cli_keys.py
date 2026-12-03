from __future__ import annotations

import json
import socket
import urllib.request

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from typer.testing import CliRunner

from script_sentinel.cli import app

runner = CliRunner()


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


@pytest.fixture
def url(sqlite_url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("SENTINEL_DATABASE_URL", sqlite_url)
    return sqlite_url


def test_create_list_and_revoke_keys(url: str) -> None:
    assert _invoke("keys", "list") == (
        0,
        "no API keys; create one with: sentinel keys create NAME --role admin\n",
    )
    code, out = _invoke("keys", "create", "alice@example.com", "--role", "admin")
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "created admin key 'alice@example.com'"
    assert lines[1].startswith("token: sst_")
    assert "not shown again" in lines[2]

    code, token = _invoke("keys", "create", "ci", "--role", "operator", "--token-only")
    assert code == 0
    assert token.startswith("sst_")
    assert token.count("\n") == 1

    code, out = _invoke("keys", "create", "dash", "--expires-in-days", "30", "--json")
    created = json.loads(out)
    assert (code, created["role"], created["active"]) == (0, "reader", True)
    assert created["token"].startswith(created["prefix"] + "_")
    assert created["expires_at"] is not None

    listed = json.loads(_invoke("keys", "list", "--json")[1])
    assert [k["name"] for k in listed] == ["alice@example.com", "ci", "dash"]
    assert all("token" not in k for k in listed)
    assert token.strip() not in _invoke("keys", "list")[1]

    code, out = _invoke("keys", "revoke", "ci")
    assert code == 0
    assert out.startswith("revoked key 'ci' at ")
    revoked = json.loads(_invoke("keys", "revoke", "ci", "--json")[1])
    assert (revoked["active"], revoked["revoked_at"] is not None) == (False, True)
    text = _invoke("keys", "list")[1].splitlines()
    assert text[1].split()[:3] == ["ci", "operator", "REVOKED"]
    assert text[0].split()[:3] == ["alice@example.com", "admin", "active"]
    assert text[0].endswith("last used never")


def test_key_errors_exit_cleanly(url: str) -> None:
    assert _invoke("keys", "create", "ci")[0] == 0
    code, out = _invoke("keys", "create", "ci")
    assert (code, "already exists" in out) == (1, True)
    code, out = _invoke("keys", "create", "Not Valid")
    assert (code, "invalid key name" in out) == (2, True)
    code, out = _invoke("keys", "revoke", "nobody")
    assert (code, "no API key named 'nobody'" in out) == (1, True)
    assert _invoke("keys", "create", "x", "--role", "root")[0] == 2


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def test_the_worker_serves_metrics_and_traces_on_request(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The worker installs its tracer provider globally; keep it out of this process's.
    installed: list[object] = []
    monkeypatch.setattr(trace, "set_tracer_provider", installed.append)
    monkeypatch.setenv("SENTINEL_OTEL_EXPORTER", "console")
    port = _free_port()
    code, out = _invoke("worker", "--once", "--json", "--metrics-port", str(port))
    assert code == 0, out
    assert json.loads(out)["scans"] == []
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as response:
        text = response.read().decode()
    assert "sentinel_build_info" in text
    assert "# HELP sentinel_scans_total" in text
    (provider,) = installed
    assert isinstance(provider, TracerProvider)
    assert provider.resource.attributes["service.name"] == "script-sentinel-worker"
