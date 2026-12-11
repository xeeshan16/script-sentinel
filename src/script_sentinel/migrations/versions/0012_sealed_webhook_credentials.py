"""Room for sealed webhook URLs and secrets.

A sealed value (``sealed:v1:<key id>:<base64url>``) is longer than the plaintext it holds,
so ``webhooks.url`` and ``webhooks.secret`` become TEXT. The rows are not touched here:
``sentinel webhooks reseal`` seals them once a keyring is configured, and
``reseal --plaintext`` opens them again before a downgrade.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-11
"""

from __future__ import annotations

import logging

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("webhooks") as batch:
        batch.alter_column("url", type_=sa.Text(), existing_type=sa.String(2048))
        batch.alter_column("secret", type_=sa.Text(), existing_type=sa.String(128))


def downgrade() -> None:
    # The columns stay TEXT: it holds everything VARCHAR did, and narrowing it would fail on
    # sealed rows, which also blocks a downgrade to base that drops the table anyway.
    sealed = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT count(*) FROM webhooks WHERE url LIKE 'sealed:%' OR secret LIKE 'sealed:%'"
            )
        )
        .scalar_one()
    )
    if sealed:
        logging.getLogger("alembic.runtime.migration").warning(
            "%d webhook(s) still have sealed credentials, which code before 0012 can't open; "
            "run `sentinel webhooks reseal --plaintext` with the keyring before using it",
            sealed,
        )
