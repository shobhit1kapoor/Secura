"""Add immutable signed receipts for committed local effects."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b14c09ef2f70"
down_revision: Union[str, Sequence[str], None] = "96fb403f3aa1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_execution_receipts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("operation_id", sa.String(36), nullable=False),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("claims_json", sa.String(8000), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_receipt_tenant_id"),
        sa.UniqueConstraint("tenant_id", "operation_id", name="uq_secura_receipt_operation"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "operation_id"],
            ["secura_operations.tenant_id", "secura_operations.id"],
            name="fk_secura_receipt_operation_tenant",
        ),
    )
    op.create_index("ix_secura_execution_receipts_tenant_id", "secura_execution_receipts", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_secura_execution_receipts_tenant_id", table_name="secura_execution_receipts")
    op.drop_table("secura_execution_receipts")
