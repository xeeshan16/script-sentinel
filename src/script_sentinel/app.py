"""The FastAPI application."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from types import EllipsisType

import httpx
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from script_sentinel import __version__
from script_sentinel.api import alerts as alerts_api
from script_sentinel.api import authorization as authorization_api
from script_sentinel.api import csp as csp_api
from script_sentinel.api import evidence as evidence_api
from script_sentinel.api import findings as findings_api
from script_sentinel.api import identity as identity_api
from script_sentinel.api import scans as scans_api
from script_sentinel.api import sites as sites_api
from script_sentinel.api.middleware import MetricsMiddleware, telemetry_config
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker
from script_sentinel.explain import Explainer
from script_sentinel.fetch import PageFetcher
from script_sentinel.ingest import BufferedSink, Publisher, QueueSink, ReportSink
from script_sentinel.limitstore import SharedBuckets, SharedFailureThrottle, SharedRateLimiter
from script_sentinel.metrics import INGEST, exposition
from script_sentinel.oidc import OidcConfigError, TokenVerifier
from script_sentinel.oidc_login import LoginClient
from script_sentinel.ratelimit import FailureThrottle, RateLimiter
from script_sentinel.render import Renderer
from script_sentinel.sealing import Keyring
from script_sentinel.sites import ConflictError, NotFoundError, SiteError, ValidationError
from script_sentinel.triage_sessions import SessionStore
from script_sentinel.triage_ui import triage_ui_router

_STATUS: dict[type[SiteError], int] = {
    NotFoundError: status.HTTP_404_NOT_FOUND,
    ConflictError: status.HTTP_409_CONFLICT,
    ValidationError: status.HTTP_422_UNPROCESSABLE_CONTENT,
}


def make_sink(
    settings: Settings,
    sessionmaker: async_sessionmaker[AsyncSession],
    *,
    publisher: Publisher | None = None,
) -> ReportSink | None:
    """The sink for the configured ingest mode; ``None`` for direct writes."""
    if settings.csp_ingest_mode == "buffered":
        return BufferedSink(
            sessionmaker,
            max_groups=settings.csp_max_groups_per_site,
            max_pending=settings.csp_buffer_max_reports,
            flush_at=settings.csp_flush_reports,
            flush_interval=settings.csp_flush_interval_seconds,
            retention=timedelta(days=settings.csp_rollup_retention_days),
        )
    if settings.csp_ingest_mode == "kafka":
        if publisher is None:
            from script_sentinel.kafka import AioKafkaPublisher

            assert settings.kafka_bootstrap_servers is not None  # checked by Settings
            publisher = AioKafkaPublisher(
                settings.kafka_bootstrap_servers,
                settings.kafka_topic,
                send_timeout=settings.kafka_send_timeout_seconds,
            )
        return QueueSink(publisher, retry_after=settings.kafka_send_timeout_seconds)
    return None


def share_limits(app: FastAPI, settings: Settings, buckets: SharedBuckets) -> None:
    """Replace the app's in-process limits with ones shared through ``buckets``."""
    app.state.csp_limiter = SharedRateLimiter(
        buckets,
        settings.csp_reports_per_minute / 60,
        settings.csp_burst,
        lease=min(settings.csp_limit_lease, settings.csp_burst),
    )
    if settings.auth_failure_burst:
        app.state.auth_throttle = SharedFailureThrottle(
            buckets,
            settings.auth_failures_per_minute / 60,
            settings.auth_failure_burst,
            sync_seconds=settings.limit_sync_seconds,
            max_keys=settings.auth_failure_max_clients,
        )


def create_app(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    publisher: Publisher | None = None,
    renderer: Renderer | None = None,
    explainer: Explainer | None = None,
    oidc_transport: httpx.AsyncBaseTransport | None = None,
    webhook_keyring: Keyring | EllipsisType | None = ...,
) -> FastAPI:
    """Build the app. ``transport`` replaces the network for page fetches, ``publisher``
    the Kafka producer in kafka mode, and ``renderer`` and ``explainer`` the configured
    ones; ``oidc_transport`` replaces the network to the identity provider (tests).
    ``webhook_keyring`` is the keyring the caller already opened (``serve`` does, to stop
    with a clean message), so Vault isn't asked twice; by default it is opened here."""
    settings = settings or Settings()
    limits = settings.fetch_limits()
    if renderer is None:
        renderer = settings.make_renderer()
    if explainer is None:
        explainer = settings.make_explainer()
    # Loaded now, so a missing or unreadable key stops the API from starting.
    evidence_signer = settings.make_evidence_signer()
    # Likewise for the keys that seal webhook URLs and secrets.
    if isinstance(webhook_keyring, EllipsisType):
        webhook_keyring = settings.webhook_keyring()
    # The issuer's keys are fetched on first use, so the API starts (and takes API keys)
    # while the identity provider is down.
    oidc_config = settings.oidc_config()
    oidc = TokenVerifier(oidc_config, oidc_transport) if oidc_config is not None else None
    login_config = settings.triage_login_config(oidc_config)
    triage_login = (
        LoginClient(login_config, oidc, oidc_transport)
        if login_config is not None and oidc is not None
        else None
    )
    session_config = settings.triage_session_config(login_config)
    if session_config is not None and webhook_keyring is None:
        raise OidcConfigError(
            "SENTINEL_TRIAGE_SESSION_HOURS needs a keyring (SENTINEL_WEBHOOK_KEYS or "
            "SENTINEL_WEBHOOK_KEYS_FILE): refresh tokens are only stored sealed"
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = make_engine(settings.database_url, pool_pre_ping=True)
        app.state.engine = engine
        app.state.sessionmaker = make_sessionmaker(engine)
        if session_config is not None and triage_login is not None and webhook_keyring:
            app.state.triage_sessions = SessionStore(
                app.state.sessionmaker, webhook_keyring, triage_login, session_config
            )
        if settings.limit_store == "database":
            share_limits(app, settings, SharedBuckets(app.state.sessionmaker))
        sink = make_sink(settings, app.state.sessionmaker, publisher=publisher)
        app.state.csp_sink = sink
        try:
            if sink is not None:
                await sink.start()
                INGEST.track(sink)
            yield
        finally:
            if sink is not None:
                INGEST.untrack(sink)
            # Flush or close the sink while the database is still there.
            if sink is not None:
                await sink.close()
            if renderer is not None:
                await renderer.aclose()
            await explainer.aclose()
            if triage_login is not None:
                await triage_login.aclose()
            if oidc is not None:
                await oidc.aclose()
            await engine.dispose()

    app = FastAPI(
        title="script-sentinel",
        version=__version__,
        summary="Integrity monitoring for the third-party scripts your pages load.",
        lifespan=lifespan,
        telemetry=telemetry_config(),
    )
    app.state.settings = settings
    app.add_middleware(MetricsMiddleware)
    # A fresh fetcher per scan, so each scan reads robots.txt again.
    guard = settings.address_guard()
    app.state.fetcher_factory = lambda: PageFetcher(
        limits, transport=transport, address_guard=guard
    )
    # One renderer (one browser, launched on first use) shared by the app's scans.
    app.state.renderer = renderer
    # One explainer (one HTTP client, for an LLM) shared by the app's requests.
    app.state.explainer = explainer
    app.state.evidence_signer = evidence_signer
    app.state.webhook_keyring = webhook_keyring
    app.state.oidc = oidc
    app.state.triage_login = triage_login
    app.state.triage_sessions = None  # started with the database, in the lifespan
    app.state.csp_limiter = RateLimiter(settings.csp_reports_per_minute / 60, settings.csp_burst)
    app.state.auth_throttle = (
        FailureThrottle(
            settings.auth_failures_per_minute / 60,
            settings.auth_failure_burst,
            max_keys=settings.auth_failure_max_clients,
        )
        if settings.auth_failure_burst
        else None
    )

    @app.exception_handler(SiteError)
    async def _site_error(_request: Request, exc: SiteError) -> JSONResponse:
        code = next(c for t, c in _STATUS.items() if isinstance(exc, t))
        return JSONResponse(status_code=code, content={"detail": str(exc)})

    @app.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, str]:
        """Liveness: the process is up."""
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    async def readyz(request: Request) -> JSONResponse:
        """Readiness: the database answers."""
        try:
            async with request.app.state.engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception as exc:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "unavailable", "database": type(exc).__name__},
            )
        return JSONResponse({"status": "ok", "database": "ok"})

    if settings.metrics_enabled:

        @app.get("/metrics", tags=["health"], include_in_schema=False)
        async def metrics() -> Response:
            """Prometheus metrics (see metrics.py: no label names a site or a key)."""
            body, content_type = exposition()
            return Response(body, media_type=content_type)

    app.include_router(sites_api.router)
    app.include_router(scans_api.router)
    app.include_router(authorization_api.router)
    app.include_router(findings_api.router)
    app.include_router(csp_api.router)
    app.include_router(alerts_api.router)
    app.include_router(evidence_api.router)
    app.include_router(identity_api.router)
    if settings.triage_ui_enabled:
        app.include_router(triage_ui_router())
    return app
