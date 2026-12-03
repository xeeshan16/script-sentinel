from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import ConsoleSpanExporter
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode
from prometheus_client import REGISTRY

from script_sentinel import telemetry
from script_sentinel.app import create_app
from script_sentinel.config import Settings
from tests.conftest import FixtureSite

EXAMPLES = Path(__file__).parent.parent / "examples"


def _sample(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def _named(exporter: InMemorySpanExporter, name: str) -> list[ReadableSpan]:
    return [s for s in exporter.get_finished_spans() if s.name == name]


# --- Metrics --------------------------------------------------------------------------------


def test_requests_are_counted_by_route_template(client: TestClient) -> None:
    before = _sample(
        "sentinel_http_requests_total", method="GET", route="/v1/sites/{name}", status="404"
    )
    assert client.get("/v1/sites/secret-shop").status_code == 404
    assert client.get("/not/a/route").status_code == 404
    assert client.request("BREW", "/v1/sites").status_code == 405

    body = client.get("/metrics")
    assert body.headers["content-type"].startswith("text/plain")
    text = body.text
    assert (
        _sample(
            "sentinel_http_requests_total", method="GET", route="/v1/sites/{name}", status="404"
        )
        == before + 1
    )
    assert 'route="unmatched"' in text
    assert 'method="OTHER",route="/v1/sites",status="405"' in text
    # Paths are never labels: nothing names the site that was asked for.
    assert "secret-shop" not in text
    assert "sentinel_http_request_duration_seconds_bucket" in text
    assert f'sentinel_build_info{{version="{__import__("script_sentinel").__version__}"}}' in text


def test_metrics_can_be_switched_off(sqlite_url: str) -> None:
    app = create_app(Settings(database_url=sqlite_url, metrics_enabled=False))
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 404


def test_scans_and_findings_are_counted(
    client: TestClient, fixture_site: FixtureSite, cdn: FixtureSite
) -> None:
    cdn.set("/tag.js", "track(1);", content_type="text/javascript")
    fixture_site.page("/", f'<script src="{cdn.url("/tag.js")}"></script>')
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": [fixture_site.origin]})
    client.post("/v1/sites/shop/pages", json={"url": fixture_site.url("/")})
    scans = _sample("sentinel_scans_total", trigger="api", status="completed")
    changed = _sample("sentinel_findings_raised_total", kind="script.changed", severity="low")
    durations = _sample("sentinel_scan_duration_seconds_count", trigger="api")

    assert client.post("/v1/sites/shop/scans").json()["findings_new"] == 0
    cdn.set("/tag.js", "track(2);", content_type="text/javascript")
    second = client.post("/v1/sites/shop/scans").json()
    kinds = {(f["kind"], f["severity"]) for f in second["findings"]}

    assert _sample("sentinel_scans_total", trigger="api", status="completed") == scans + 2
    assert _sample("sentinel_scan_duration_seconds_count", trigger="api") == durations + 2
    assert ("script.changed", "low") in kinds
    assert (
        _sample("sentinel_findings_raised_total", kind="script.changed", severity="low")
        == changed + 1
    )


def test_csp_reports_are_counted_by_outcome(client: TestClient) -> None:
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": ["https://shop.example.com"]})
    accepted = _sample("sentinel_csp_reports_total", outcome="accepted", reason="")
    extension = _sample("sentinel_csp_reports_total", outcome="dropped", reason="extension")
    response = client.post(
        "/v1/reports/csp/shop",
        content=(EXAMPLES / "csp-reports" / "reporting-api.json").read_bytes(),
        headers={"content-type": "application/reports+json"},
    )
    assert response.json()["accepted"] == 3
    assert _sample("sentinel_csp_reports_total", outcome="accepted", reason="") == accepted + 3
    assert (
        _sample("sentinel_csp_reports_total", outcome="dropped", reason="extension")
        == extension + 1
    )


def test_buffered_ingest_exposes_its_counters_while_it_runs(sqlite_url: str) -> None:
    settings = Settings(database_url=sqlite_url, csp_ingest_mode="buffered")
    with TestClient(create_app(settings)) as client:
        text = client.get("/metrics").text
        assert 'sentinel_csp_ingest_pending{mode="buffered"} 0.0' in text
        assert 'sentinel_csp_ingest_refused{mode="buffered"} 0.0' in text
        assert "sentinel_csp_ingest_published" not in text
    assert REGISTRY.get_sample_value("sentinel_csp_ingest_pending", {"mode": "buffered"}) is None


# --- Traces ---------------------------------------------------------------------------------


def test_requests_get_server_spans_that_continue_the_callers_trace(
    client: TestClient, spans: InMemorySpanExporter
) -> None:
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    parent = "00f067aa0ba902b7"
    client.get("/v1/sites/shop", headers={"traceparent": f"00-{trace_id}-{parent}-01"})
    client.get("/healthz")
    client.get("/metrics")

    (span,) = [s for s in spans.get_finished_spans() if s.kind is SpanKind.SERVER]
    assert span.name == "GET /v1/sites/{name}"
    assert f"{span.context.trace_id:032x}" == trace_id
    assert span.parent is not None
    assert f"{span.parent.span_id:016x}" == parent
    assert span.attributes is not None
    assert span.attributes["http.route"] == "/v1/sites/{name}"
    assert span.attributes["http.response.status_code"] == 404
    # Probes and scrapes aren't traced at all.
    assert all(s.context.trace_id == span.context.trace_id for s in spans.get_finished_spans())


def test_a_server_error_marks_the_span(sqlite_url: str, spans: InMemorySpanExporter) -> None:
    app = create_app(Settings(database_url=sqlite_url))

    async def boom() -> None:
        raise RuntimeError("kaboom")

    app.add_api_route("/boom", boom)
    with TestClient(app, raise_server_exceptions=False) as client:
        before = _sample("sentinel_http_requests_total", method="GET", route="/boom", status="500")
        assert client.get("/boom").status_code == 500
    (span,) = _named(spans, "GET /boom")
    assert span.status.status_code is StatusCode.ERROR
    assert (
        _sample("sentinel_http_requests_total", method="GET", route="/boom", status="500")
        == before + 1
    )


def test_a_scan_is_traced_phase_by_phase(
    client: TestClient,
    fixture_site: FixtureSite,
    cdn: FixtureSite,
    spans: InMemorySpanExporter,
) -> None:
    cdn.set("/tag.js", "track(1);", content_type="text/javascript")
    fixture_site.page("/", f'<script src="{cdn.url("/tag.js")}"></script>')
    client.post("/v1/sites", json={"name": "shop", "allowed_origins": [fixture_site.origin]})
    client.post("/v1/sites/shop/pages", json={"url": fixture_site.url("/")})
    spans.clear()
    scan_id = client.post("/v1/sites/shop/scans").json()["id"]

    (request,) = _named(spans, "POST /v1/sites/{name}/scans")
    (scan,) = _named(spans, "scan")
    by_id = {s.context.span_id: s for s in spans.get_finished_spans()}
    ancestors = []
    parent = scan.parent
    while parent is not None:
        ancestors.append(by_id[parent.span_id].name)
        parent = by_id[parent.span_id].parent
    # The request's server span, through FastAPI's endpoint span.
    assert ancestors[-1] == request.name
    assert scan.attributes is not None
    assert scan.attributes["sentinel.site"] == "shop"
    assert scan.attributes["sentinel.trigger"] == "api"
    assert scan.attributes["sentinel.scan_id"] == scan_id
    assert scan.attributes["sentinel.scan_status"] == "completed"
    phases = {
        s.name: s
        for s in spans.get_finished_spans()
        if s.parent is not None and s.parent.span_id == scan.context.span_id
    }
    assert set(phases) == {"scan.fetch_pages", "scan.fetch_scripts", "scan.record"}
    assert phases["scan.fetch_scripts"].attributes == {"scripts": 1}
    (page,) = _named(spans, "page.fetch")
    assert page.parent is not None
    assert page.parent.span_id == phases["scan.fetch_pages"].context.span_id
    assert page.attributes == {"url.full": fixture_site.url("/"), "sentinel.outcome": "ok"}


def test_tracing_is_off_unless_configured(sqlite_url: str) -> None:
    settings = Settings(database_url=sqlite_url)
    assert telemetry.build_provider(settings) is None
    assert telemetry.configure_tracing(settings) is None


def test_providers_carry_the_service_and_the_sampler(sqlite_url: str) -> None:
    settings = Settings(database_url=sqlite_url, otel_sample_ratio=0.25)
    exporter = InMemorySpanExporter()
    provider = telemetry.build_provider(settings, service_name="svc", exporter=exporter)
    assert provider is not None
    assert provider.resource.attributes["service.name"] == "svc"
    assert "TraceIdRatioBased{0.25}" in provider.sampler.get_description()
    provider.shutdown()

    console = Settings(database_url=sqlite_url, otel_exporter="console")
    assert isinstance(telemetry._exporter(console.otel_exporter), ConsoleSpanExporter)
    assert isinstance(telemetry._exporter("otlp"), OTLPSpanExporter)


def test_configure_tracing_installs_the_provider(
    sqlite_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    installed: list[object] = []
    monkeypatch.setattr(trace, "set_tracer_provider", installed.append)
    settings = Settings(database_url=sqlite_url, otel_exporter="console")
    provider = telemetry.configure_tracing(settings)
    assert provider is not None
    assert installed == [provider]
    assert provider.resource.attributes["service.name"] == "script-sentinel"
    provider.shutdown()
