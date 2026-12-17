"""Comparing the body the rendering browser received with the fetcher's (cloaking).

Each script fetch of a site that renders its pages records how the browser's body for the
URL compared with the fetcher's, the browser's hash, and the version it was recorded as
when the two differ. Findings gain the ``script.cloaked`` kind; ``findings.kind`` is a
plain string, so that needs no change here.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

_RENDER_CHECKS = ("match", "differs", "volatile", "unchecked")


def upgrade() -> None:
    # Migrations run with SQLite's foreign keys off (see env.py), so batch mode may rebuild
    # the table to add the CHECK and foreign key constraints.
    with op.batch_alter_table("script_fetches") as batch:
        batch.add_column(
            sa.Column(
                "render_check",
                sa.Enum(
                    *_RENDER_CHECKS,
                    name="render_check",
                    native_enum=False,
                    create_constraint=True,
                    length=16,
                ),
                nullable=True,
            )
        )
        batch.add_column(sa.Column("rendered_sha384", sa.String(96), nullable=True))
        batch.add_column(sa.Column("rendered_version_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key(
            "fk_script_fetches_rendered_version_id_script_versions",
            "script_versions",
            ["rendered_version_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("script_fetches") as batch:
        batch.drop_constraint(
            "fk_script_fetches_rendered_version_id_script_versions", type_="foreignkey"
        )
        batch.drop_constraint("render_check", type_="check")
        batch.drop_column("rendered_version_id")
        batch.drop_column("rendered_sha384")
        batch.drop_column("render_check")
