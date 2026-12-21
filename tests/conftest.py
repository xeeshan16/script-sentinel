from __future__ import annotations

import os
import threading
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel.app import create_app
from script_sentinel.config import Settings
from script_sentinel.db import make_engine, make_sessionmaker, migrate
from tests import testdb

# Integration tests against real PostgreSQL run when this is set (CI sets it); otherwise
# the same tests run against SQLite only. Under pytest-xdist each worker gets its own
# database next to the configured one (sentinel_gw0, sentinel_gw1, ...).
_POSTGRES_BASE_URL = os.environ.get("SENTINEL_TEST_DATABASE_URL")
POSTGRES_URL = (
    testdb.worker_url(_POSTGRES_BASE_URL, os.environ.get("PYTEST_XDIST_WORKER"))
    if _POSTGRES_BASE_URL
    else None
)


_SPANS = InMemorySpanExporter()


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    """Spans finished during the test. A global tracer provider can be installed once per
    process, so the first test that asks installs one and later ones clear it."""
    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(_SPANS))
        trace.set_tracer_provider(provider)
    _SPANS.clear()
    yield _SPANS
    _SPANS.clear()


@pytest.fixture(autouse=True)
def _auth_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Most tests exercise what is behind the API key check, so they run with it off.

    The checks themselves are tested in test_auth.py and test_api_auth.py, which turn them
    on explicitly; the default for a real deployment is on.
    """
    monkeypatch.setenv("SENTINEL_AUTH_MODE", "off")


@pytest.fixture(scope="session")
def _sqlite_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A SQLite file migrated to head once per session, copied for every test."""
    path = tmp_path_factory.mktemp("template") / "sentinel.db"
    migrate.upgrade(f"sqlite+aiosqlite:///{path}")
    return path


def _fresh_sqlite(template: Path, tmp_path: Path) -> str:
    target = tmp_path / "sentinel.db"
    testdb.copy_sqlite(template, target)
    return f"sqlite+aiosqlite:///{target}"


@pytest.fixture
def sqlite_url(_sqlite_template: Path, tmp_path: Path) -> str:
    """A migrated, empty SQLite database file."""
    return _fresh_sqlite(_sqlite_template, tmp_path)


@pytest.fixture(scope="session")
def _postgres_database() -> str:
    """This process's PostgreSQL database, created if needed and migrated to head."""
    if not POSTGRES_URL or not _POSTGRES_BASE_URL:
        pytest.skip("set SENTINEL_TEST_DATABASE_URL to run PostgreSQL integration tests")
    testdb.create_database(_POSTGRES_BASE_URL, POSTGRES_URL)
    testdb.rebuild_postgres(POSTGRES_URL)
    return POSTGRES_URL


@pytest.fixture(params=["sqlite", pytest.param("postgres", marks=pytest.mark.postgres)])
def database_url(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    """A migrated, empty database: SQLite always, PostgreSQL when configured.

    Both start from a schema migrated once per session: SQLite copies a template file and
    PostgreSQL truncates every table. The migrations themselves are exercised in
    test_migrations.py; a test that leaves PostgreSQL off head gets it rebuilt.
    """
    if request.param == "sqlite":
        return _fresh_sqlite(request.getfixturevalue("_sqlite_template"), tmp_path)
    url: str = request.getfixturevalue("_postgres_database")
    testdb.reset_postgres(url)
    return url


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    """A session on a fresh database. Tests commit explicitly when they need to."""
    engine = make_engine(database_url)
    try:
        async with make_sessionmaker(engine)() as s:
            yield s
    finally:
        await engine.dispose()


@pytest.fixture
def client(database_url: str) -> Iterator[TestClient]:
    app = create_app(Settings(database_url=database_url, default_scan_interval_hours=24))
    with TestClient(app) as c:
        yield c


@dataclass
class Route:
    body: bytes
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    # Served instead of ``body`` to user agents that say they are a browser ("Mozilla/"):
    # how a cloaking skimmer hides from scanners.
    browser_body: bytes | None = None


class FixtureSite:
    """A real HTTP server on 127.0.0.1 serving routes that tests can change mid-test."""

    def __init__(self) -> None:
        self.routes: dict[str, Route] = {}
        self.requests: list[tuple[str, str]] = []  # (path, user agent)
        self.headers: dict[str, dict[str, str]] = {}  # path -> the last request's headers
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                site.requests.append((self.path, self.headers.get("user-agent", "")))
                site.headers[self.path] = {k.lower(): v for k, v in self.headers.items()}
                route = site.routes.get(self.path) or Route(b"not found", 404)
                body = route.body
                if route.browser_body is not None and "Mozilla/" in self.headers.get(
                    "user-agent", ""
                ):
                    body = route.browser_body
                self.send_response(route.status)
                headers = {"content-type": "text/html; charset=utf-8", **route.headers}
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def url(self, path: str) -> str:
        return self.origin + path

    def page(self, path: str, html: str) -> None:
        self.routes[path] = Route(html.encode("utf-8"))

    def set(self, path: str, body: bytes | str, status: int = 200, **headers: str) -> None:
        """Serve ``body`` at ``path``; ``content_type="..."`` sets the content-type header."""
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.routes[path] = Route(
            raw, status, {key.replace("_", "-"): value for key, value in headers.items()}
        )

    def cloak(self, path: str, *, clean: str, for_browsers: str) -> None:
        """Serve ``for_browsers`` to browsers and ``clean`` to everything else."""
        self.routes[path] = Route(
            clean.encode("utf-8"),
            headers={"content-type": "text/javascript"},
            browser_body=for_browsers.encode("utf-8"),
        )

    def paths(self) -> list[str]:
        return [path for path, _ in self.requests]


@pytest.fixture
def fixture_site() -> Iterator[FixtureSite]:
    site = FixtureSite()
    site.start()
    try:
        yield site
    finally:
        site.stop()


@pytest.fixture
def cdn() -> Iterator[FixtureSite]:
    """A second local server: a different origin, standing in for a vendor's CDN."""
    site = FixtureSite()
    site.start()
    try:
        yield site
    finally:
        site.stop()
