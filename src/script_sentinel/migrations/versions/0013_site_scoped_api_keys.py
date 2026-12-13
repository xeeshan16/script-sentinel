"""API keys limited to some sites.

``api_keys.site_scoped`` marks a key that only reaches the sites ``api_key_sites`` lists
for it. Existing keys keep reaching every site.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("api_keys") as batch:
        batch.add_column(
            sa.Column("site_scoped", sa.Boolean(), server_default=sa.false(), nullable=False)
        )
    op.create_table(
        "api_key_sites",
        sa.Column("api_key_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["api_key_id"],
            ["api_keys.id"],
            name="fk_api_key_sites_api_key_id_api_keys",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["sites.id"], name="fk_api_key_sites_site_id_sites", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("api_key_id", "site_id", name="pk_api_key_sites"),
    )
    op.create_index("ix_api_key_sites_site_id", "api_key_sites", ["site_id"])


def downgrade() -> None:
    # A scoped key would reach every site once the flag is gone, so revoke those first.
    op.execute(
        sa.text(
            "UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE site_scoped AND revoked_at IS NULL"
        )
    )
    op.drop_index("ix_api_key_sites_site_id", table_name="api_key_sites")
    op.drop_table("api_key_sites")
    with op.batch_alter_table("api_keys") as batch:
        batch.drop_column("site_scoped")
