"""Prometheus metrics.

The API serves them at ``/metrics`` and the worker on ``SENTINEL_WORKER_METRICS_PORT``.
Labels are bounded on purpose: HTTP requests are labelled by route template (never the raw
path), and nothing is labelled by site, URL or key name, so a busy deployment can't blow up
the series count and nothing in the metrics names what is being monitored.

The metrics live in the default registry, so the process collectors (CPU, memory, open
files) come with them. They are module-level: one set per process, shared by every app
and worker in it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Protocol

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    CollectorRegistry,
    Counter,
    Histogram,
    Info,
    generate_latest,
)
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

from script_sentinel import __version__

BUILD = Info("sentinel_build", "The running script-sentinel version.")
BUILD.info({"version": __version__})

HTTP_REQUESTS = Counter(
    "sentinel_http_requests",
    "HTTP requests answered, by method, route template and status code.",
    ["method", "route", "status"],
)
HTTP_DURATION = Histogram(
    "sentinel_http_request_duration_seconds",
    "Time to answer an HTTP request, by method and route template.",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
)
AUTH_FAILURES = Counter(
    "sentinel_auth_failures",
    "Requests refused by the key and token checks: missing, malformed, unknown, revoked, "
    "expired, claims (a token the issuer signed that isn't for this service or doesn't name "
    "a person), forbidden (no role for this, or outside the sites it covers), throttled (too "
    "many failed attempts from the client's address), or unavailable (the identity "
    "provider's keys can't be fetched).",
    ["reason"],
)
TRIAGE_SIGN_INS = Counter(
    "sentinel_triage_sign_ins",
    "Sign-ins on the triage page through the identity provider, by outcome: ok, refused "
    "(the provider refused the code), rejected (its token wouldn't be accepted), nonce (the "
    "token wasn't for the sign-in the tab started), no_role (the person's groups give no "
    "role), malformed (a bad request), throttled, or unavailable (the provider can't be "
    "reached).",
    ["outcome"],
)
TRIAGE_SESSIONS = Counter(
    "sentinel_triage_sessions",
    "Triage sessions (kept sign-ins) by event: started, no_refresh_token (the provider "
    "gave none, so nothing was kept), renewed (a new token from the provider), reused "
    "(another tab's still-fresh token), unavailable (the provider can't be reached; the "
    "session is kept), signed_out, or why one ended: unknown, expired, idle, refused (the "
    "provider no longer honours the grant), rejected, no_role, changed (another person), "
    "nonce, unreadable (its keyring key is gone).",
    ["outcome"],
)
LIMIT_STORE_ERRORS = Counter(
    "sentinel_limit_store_errors",
    "Rate limit checks that couldn't reach the shared store (SENTINEL_LIMIT_STORE=database) "
    "and used the process's own count instead, by limit: csp or auth.",
    ["limit"],
)
SCANS = Counter(
    "sentinel_scans",
    "Scans recorded, by trigger (manual, api, schedule) and status.",
    ["trigger", "status"],
)
SCAN_DURATION = Histogram(
    "sentinel_scan_duration_seconds",
    "Time from a scan's start to its record, by trigger.",
    ["trigger"],
    buckets=(0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600),
)
FINDINGS = Counter(
    "sentinel_findings_raised",
    "Findings raised by scans, by kind and severity.",
    ["kind", "severity"],
)
RENDER_CHECKS = Counter(
    "sentinel_render_checks",
    "Script bodies the rendering browser received, compared with the fetcher's, by outcome "
    "(match, differs, volatile, unchecked).",
    ["outcome"],
)
CSP_REPORTS = Counter(
    "sentinel_csp_reports",
    "CSP reports received by the collector: accepted (counted or queued) or dropped, by reason.",
    ["outcome", "reason"],
)
WEBHOOK_ATTEMPTS = Counter(
    "sentinel_webhook_attempts",
    "Webhook delivery attempts, by outcome: delivered, retrying or failed.",
    ["outcome"],
)
WORKER_TICKS = Counter(
    "sentinel_worker_ticks",
    "Worker ticks, by outcome: ok, or error (the tick raised and is retried).",
    ["outcome"],
)


class _HasStatus(Protocol):
    def status(self) -> dict[str, object]: ...


class IngestCollector(Collector):
    """Reads the CSP sinks' in-memory counters at scrape time (buffered and kafka modes).

    Sinks are tracked while their app runs; sinks of one mode in one process are summed.
    """

    _KEYS = (
        ("pending", "CSP reports waiting in the buffer."),
        ("written", "CSP reports this process wrote to the database."),
        ("refused", "CSP reports answered 503 because the buffer was full."),
        ("published", "CSP reports this process published to Kafka."),
        ("failures", "Kafka publishes that failed."),
    )

    def __init__(self) -> None:
        self._sinks: list[_HasStatus] = []

    def track(self, sink: _HasStatus) -> None:
        self._sinks.append(sink)

    def untrack(self, sink: _HasStatus) -> None:
        self._sinks = [s for s in self._sinks if s is not sink]

    def collect(self) -> Iterator[Metric]:
        totals: dict[str, dict[str, int]] = {}
        for sink in list(self._sinks):
            status = sink.status()
            mode = str(status["mode"])
            for key, _ in self._KEYS:
                value = status.get(key)
                if isinstance(value, int):
                    by_mode = totals.setdefault(key, {})
                    by_mode[mode] = by_mode.get(mode, 0) + value
        for key, help_text in self._KEYS:
            if key in totals:
                family = GaugeMetricFamily(f"sentinel_csp_ingest_{key}", help_text, labels=["mode"])
                for mode, value in sorted(totals[key].items()):
                    family.add_metric([mode], value)
                yield family


INGEST = IngestCollector()
REGISTRY.register(INGEST)


def exposition(registry: CollectorRegistry = REGISTRY) -> tuple[bytes, str]:
    """The text exposition of ``registry`` and its content type."""
    return generate_latest(registry), CONTENT_TYPE_LATEST


def count_csp(accepted: int, dropped: Iterable[tuple[str, int]]) -> None:
    if accepted:
        CSP_REPORTS.labels("accepted", "").inc(accepted)
    for reason, n in dropped:
        CSP_REPORTS.labels("dropped", reason).inc(n)
