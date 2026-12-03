"""OpenTelemetry tracing.

The code is instrumented with the OpenTelemetry API only, which is a no-op until a tracer
provider is installed. :func:`configure_tracing` installs one when
``SENTINEL_OTEL_EXPORTER`` is ``otlp`` or ``console``; that needs the SDK (``pip install
'script-sentinel[otel]'``).

Spans cover HTTP requests (server spans, continuing an incoming ``traceparent``), scans and
their phases, page fetches and renders, webhook deliveries, explanations and worker ticks.
Attributes name sites and routes, never tokens, page bodies or webhook secrets. Trace
context is never sent to scanned sites or webhook endpoints: they are third parties.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from opentelemetry import trace

if TYPE_CHECKING:
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SpanExporter

    from script_sentinel.config import Settings

log = logging.getLogger(__name__)

tracer = trace.get_tracer("script_sentinel")


def _exporter(kind: str) -> SpanExporter:
    if kind == "console":
        from opentelemetry.sdk.trace.export import ConsoleSpanExporter

        return ConsoleSpanExporter()
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    # Endpoint, headers and timeout come from the standard OTEL_EXPORTER_OTLP_* variables.
    return OTLPSpanExporter()


def build_provider(
    settings: Settings, *, service_name: str | None = None, exporter: SpanExporter | None = None
) -> TracerProvider | None:
    """A tracer provider for ``settings``, or None when tracing is off.

    ``exporter`` replaces the configured one (tests). Raises ``RuntimeError`` with an
    install hint when the SDK is missing.
    """
    if settings.otel_exporter == "off" and exporter is None:
        return None
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
    except ImportError as exc:  # pragma: no cover - the dev environment has the SDK
        raise RuntimeError(
            "SENTINEL_OTEL_EXPORTER needs the OpenTelemetry SDK: "
            "pip install 'script-sentinel[otel]'"
        ) from exc
    from script_sentinel import __version__

    provider = TracerProvider(
        resource=Resource.create(
            {
                "service.name": service_name or settings.otel_service_name,
                "service.version": __version__,
            }
        ),
        sampler=ParentBased(TraceIdRatioBased(settings.otel_sample_ratio)),
    )
    provider.add_span_processor(BatchSpanProcessor(exporter or _exporter(settings.otel_exporter)))
    return provider


def configure_tracing(
    settings: Settings, *, service_name: str | None = None
) -> TracerProvider | None:
    """Install the configured provider globally. Returns it (to shut it down on exit)."""
    provider = build_provider(settings, service_name=service_name)
    if provider is not None:
        trace.set_tracer_provider(provider)
        log.info("tracing to %s as %s", settings.otel_exporter, service_name or "configured")
    return provider
