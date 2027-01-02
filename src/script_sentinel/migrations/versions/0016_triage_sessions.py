"""Sessions that keep people signed in on the triage page past their token.

With ``SENTINEL_TRIAGE_SESSION_HOURS`` the provider's refresh token is kept here, sealed
with the keyring, under the SHA-256 of a handle the browser holds in a cookie. Rows are
short-lived: they end at ``expires_at`` or when idle, and are pruned as new ones start.

Revision ID: 0016
Revises: 0015
Create Date: 2027-01-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "triage_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("handle_sha256", sa.String(64), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("subject_sha256", sa.String(64), nullable=False),
        sa.Column("refresh_token", sa.Text(), nullable=False),
        sa.Column("token", sa.Text(), nullable=False),
        sa.Column("token_expires_at", Timestamp, nullable=False),
        sa.Column("nonce_sha256", sa.String(64), nullable=True),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("last_used_at", Timestamp, nullable=False),
        sa.Column("expires_at", Timestamp, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_triage_sessions"),
        sa.UniqueConstraint("handle_sha256", name="uq_triage_sessions_handle_sha256"),
    )
    op.create_index("ix_triage_sessions_expires_at", "triage_sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_triage_sessions_expires_at", table_name="triage_sessions")
    op.drop_table("triage_sessions")
