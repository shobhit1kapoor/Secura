"""Add idempotent vendor/invoice administration and invoice journal entries."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c82d10ab7310"
down_revision: Union[str, Sequence[str], None] = "b6a8813706f2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("secura_vendors", sa.Column("idempotency_key", sa.String(200), nullable=True))
    op.create_unique_constraint(
        "uq_secura_vendor_idempotency", "secura_vendors", ["tenant_id", "idempotency_key"],
    )
    op.add_column("secura_invoices", sa.Column("idempotency_key", sa.String(200), nullable=True))
    op.create_unique_constraint(
        "uq_secura_invoice_idempotency", "secura_invoices", ["tenant_id", "idempotency_key"],
    )
    op.drop_constraint("ck_secura_ledger_entry_kind", "secura_ledger_entries", type_="check")
    op.create_check_constraint(
        "ck_secura_ledger_entry_kind", "secura_ledger_entries",
        "entry_kind IN ('opening', 'invoice', 'payment', 'reversal')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_secura_ledger_entry_kind", "secura_ledger_entries", type_="check")
    op.create_check_constraint(
        "ck_secura_ledger_entry_kind", "secura_ledger_entries",
        "entry_kind IN ('opening', 'payment', 'reversal')",
    )
    op.drop_constraint("uq_secura_invoice_idempotency", "secura_invoices", type_="unique")
    op.drop_column("secura_invoices", "idempotency_key")
    op.drop_constraint("uq_secura_vendor_idempotency", "secura_vendors", type_="unique")
    op.drop_column("secura_vendors", "idempotency_key")
