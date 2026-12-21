"""Fast, isolated test databases.

Running every migration for every test was most of the suite's time. Instead each process
migrates once: SQLite into a template file that tests copy, PostgreSQL into its own
database that is truncated between tests. A test that moves PostgreSQL off the head
revision (the migration tests do) gets the schema rebuilt before the next test.
"""

from __future__ import annotations

import asyncio
import sqlite3
from functools import cache
from importlib.resources import files
from pathlib import Path

import asyncpg
from alembic.script import ScriptDirectory
from sqlalchemy.engine import make_url

from script_sentinel.db import migrate


def worker_url(base_url: str, worker: str | None) -> str:
    """The database a pytest-xdist worker uses: ``<name>_<worker>`` next to ``base_url``."""
    if not worker:
        return base_url
    url = make_url(base_url)
    return url.set(database=f"{url.database}_{worker}").render_as_string(hide_password=False)


def _dsn(url: str) -> str:
    """The asyncpg DSN for a SQLAlchemy ``postgresql+asyncpg://`` URL."""
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@cache
def head_revision() -> str:
    script = ScriptDirectory(str(files("script_sentinel") / "migrations"))
    head = script.get_current_head()
    assert head is not None
    return head


def copy_sqlite(template: Path, target: Path) -> None:
    """Copy a SQLite database with the backup API, so nothing left in a journal is lost."""
    source = sqlite3.connect(template)
    try:
        destination = sqlite3.connect(target)
        try:
            source.backup(destination)
        finally:
            destination.close()
    finally:
        source.close()


def create_database(base_url: str, url: str) -> None:
    """Create ``url``'s database through ``base_url`` unless it is the same or exists."""
    name = make_url(url).database
    if name == make_url(base_url).database:
        return

    async def main() -> None:
        conn = await asyncpg.connect(_dsn(base_url))
        try:
            exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", name)
            if not exists:
                await conn.execute(f'CREATE DATABASE "{name}"')
        finally:
            await conn.close()

    asyncio.run(main())


async def _drop_schema(url: str) -> None:
    conn = await asyncpg.connect(_dsn(url))
    try:
        await conn.execute("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public")
    finally:
        await conn.close()


def rebuild_postgres(url: str) -> None:
    """Drop everything in the database and migrate it from scratch to head."""
    asyncio.run(_drop_schema(url))
    migrate.upgrade(url)


async def _truncate(url: str) -> bool:
    """Empty every table if the schema is at head; False when it needs a rebuild."""
    conn = await asyncpg.connect(_dsn(url))
    try:
        # A connection a test leaked would block TRUNCATE; fail the test instead of hanging.
        await conn.execute("SET lock_timeout = '10s'")
        version = await conn.fetchval(
            "SELECT version_num FROM alembic_version"
            if await conn.fetchval("SELECT to_regclass('public.alembic_version') IS NOT NULL")
            else "SELECT NULL"
        )
        if version != head_revision():
            return False
        tables = await conn.fetch(
            "SELECT tablename FROM pg_tables"
            " WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
        )
        if tables:
            names = ", ".join(f'"{row["tablename"]}"' for row in tables)
            await conn.execute(f"TRUNCATE {names} RESTART IDENTITY CASCADE")
        return True
    finally:
        await conn.close()


def reset_postgres(url: str) -> None:
    """Leave the database migrated to head with every table empty."""
    if not asyncio.run(_truncate(url)):
        rebuild_postgres(url)
