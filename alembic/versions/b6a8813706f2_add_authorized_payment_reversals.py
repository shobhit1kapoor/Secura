"""Add separately authorized, one-time invoice reversal operations."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b6a8813706f2"
down_revision: Union[str, Sequence[str], None] = "a37f0d9cc1e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "secura_invoices",
        sa.Column("reversed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_check_constraint(
        "ck_secura_invoice_reversal_settled", "secura_invoices", "NOT reversed OR settled",
    )
    op.add_column(
        "secura_operations",
        sa.Column("action", sa.String(30), nullable=False, server_default="invoice.pay"),
    )
    op.add_column(
        "secura_operations",
        sa.Column("reverses_operation_id", sa.String(36), nullable=True),
    )
    op.create_foreign_key(
        "fk_secura_operation_reversal_source", "secura_operations", "secura_operations",
        ["tenant_id", "reverses_operation_id"], ["tenant_id", "id"],
    )
    op.create_check_constraint(
        "ck_secura_operation_action", "secura_operations",
        "action IN ('invoice.pay', 'invoice.reverse')",
    )
    op.create_check_constraint(
        "ck_secura_operation_reversal_link", "secura_operations",
        "(action = 'invoice.pay' AND reverses_operation_id IS NULL) OR "
        "(action = 'invoice.reverse' AND reverses_operation_id IS NOT NULL)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_secura_operation_reversal_link", "secura_operations", type_="check")
    op.drop_constraint("ck_secura_operation_action", "secura_operations", type_="check")
    op.drop_constraint("fk_secura_operation_reversal_source", "secura_operations", type_="foreignkey")
    op.drop_column("secura_operations", "reverses_operation_id")
    op.drop_column("secura_operations", "action")
    op.drop_constraint("ck_secura_invoice_reversal_settled", "secura_invoices", type_="check")
    op.drop_column("secura_invoices", "reversed")
