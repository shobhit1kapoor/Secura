"""Add the database side of the deployment recovery epoch."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a981f71c5d30"
down_revision: Union[str, Sequence[str], None] = "ed5ca901742b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_deployment_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("recovery_epoch", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("CURRENT_TIMESTAMP")),
        sa.CheckConstraint("id = 1", name="ck_secura_deployment_state_singleton"),
        sa.CheckConstraint("recovery_epoch >= 1", name="ck_secura_recovery_epoch_positive"),
    )
    op.execute(
        "INSERT INTO secura_deployment_state (id, recovery_epoch) VALUES (1, 1)"
    )


def downgrade() -> None:
    op.drop_table("secura_deployment_state")
