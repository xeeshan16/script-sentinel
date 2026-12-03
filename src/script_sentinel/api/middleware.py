"""Prometheus metrics for every HTTP request (pure ASGI, so streaming responses and the
CSP collector's body limits are untouched).

Server spans come from FastAPI's own OpenTelemetry support (FastAPI 0.142+), which starts
one per request, continues an incoming ``traceparent`` and names it after the route
template; see :func:`telemetry_config`.
"""

from __future__ import annotations

import time
from collections.abc import MutableMapping
from typing import Any

from fastapi.telemetry import TelemetryConfig
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from script_sentinel.metrics import HTTP_DURATION, HTTP_REQUESTS

_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
# Probes and scrapes arrive every few seconds; they are counted but not traced.
UNTRACED = frozenset({"/healthz", "/readyz", "/metrics"})


def _untraced(scope: MutableMapping[str, Any]) -> bool:
    return scope.get("path") in UNTRACED


def telemetry_config() -> TelemetryConfig:
    """FastAPI's tracing: on whenever a tracer provider is installed (see telemetry.py),
    without the probes and the scrape, and never exporting on its own."""
    return {"exclude": _untraced, "auto_configure": False}


def route_template(scope: Scope) -> str:
    """The matched route's template (``/v1/sites/{name}``), or ``unmatched``."""
    route = scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else "unmatched"


class MetricsMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope["method"] if scope["method"] in _METHODS else "OTHER"
        code = 500

        async def send_status(message: Message) -> None:
            nonlocal code
            if message["type"] == "http.response.start":
                code = message["status"]
            await send(message)

        started = time.perf_counter()
        try:
            await self.app(scope, receive, send_status)
        finally:
            route = route_template(scope)
            HTTP_REQUESTS.labels(method, route, str(code)).inc()
            HTTP_DURATION.labels(method, route).observe(time.perf_counter() - started)
