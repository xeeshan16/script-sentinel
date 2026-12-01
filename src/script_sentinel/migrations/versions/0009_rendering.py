"""Rendering pages in a headless browser: the site switch, render results and discovery.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

_RENDER_STATUSES = ("ok", "failed", "unavailable")
_DISCOVERIES = ("static", "injected", "imported")


def _enum(name: str, *values: str, length: int = 16) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=length)


def upgrade() -> None:
    op.add_column(
        "sites",
        sa.Column("render_pages", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    # Migrations run with SQLite's foreign keys off (see env.py), so batch mode may rebuild
    # these tables to add the CHECK constraints without cascading into their children.
    with op.batch_alter_table("page_snapshots") as batch:
        batch.add_column(
            sa.Column("render_status", _enum("render_status", *_RENDER_STATUSES), nullable=True)
        )
        batch.add_column(sa.Column("render_error", sa.String(1024), nullable=True))
        batch.add_column(sa.Column("render_ms", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column("rendered_script_count", sa.Integer(), nullable=False, server_default="0")
        )
    with op.batch_alter_table("script_observations") as batch:
        batch.add_column(
            sa.Column(
                "discovery",
                _enum("script_discovery", *_DISCOVERIES),
                nullable=False,
                server_default="static",
            )
        )
        batch.add_column(sa.Column("initiator", sa.String(2048), nullable=True))
        batch.add_column(
            sa.Column("detached", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("script_observations") as batch:
        # The CHECK constraint is named after the enum; drop it before its column.
        batch.drop_constraint("script_discovery", type_="check")
        batch.drop_column("detached")
        batch.drop_column("initiator")
        batch.drop_column("discovery")
    with op.batch_alter_table("page_snapshots") as batch:
        batch.drop_constraint("render_status", type_="check")
        batch.drop_column("rendered_script_count")
        batch.drop_column("render_ms")
        batch.drop_column("render_error")
        batch.drop_column("render_status")
    op.drop_column("sites", "render_pages")
