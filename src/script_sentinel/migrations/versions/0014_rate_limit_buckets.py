"""Token buckets the API's replicas share.

With ``SENTINEL_LIMIT_STORE=database`` the CSP report budget and the failed API key
throttle live in ``rate_limit_buckets`` instead of each process, so a limit holds across
replicas. The table only holds buckets that aren't full, and can be emptied at any time.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-15
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rate_limit_buckets",
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("key", sa.String(length=255), nullable=False),
        sa.Column("tokens", sa.Double(), nullable=False),
        sa.Column("updated", sa.Double(), nullable=False),
        sa.Column("full_at", sa.Double(), nullable=False),
        sa.PrimaryKeyConstraint("scope", "key", name="pk_rate_limit_buckets"),
    )
    op.create_index("ix_rate_limit_buckets_full_at", "rate_limit_buckets", ["full_at"])


def downgrade() -> None:
    op.drop_index("ix_rate_limit_buckets_full_at", table_name="rate_limit_buckets")
    op.drop_table("rate_limit_buckets")
