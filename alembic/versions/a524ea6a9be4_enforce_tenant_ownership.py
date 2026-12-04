"""Enforce tenant ownership across protected-resource relationships."""
from typing import Sequence, Union

from alembic import op

revision: str = "a524ea6a9be4"
down_revision: Union[str, Sequence[str], None] = "74de9f4011bc"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Tenant-scoped composite FKs make cross-tenant relationships impossible
    # even if a future application path omits a tenant filter.
    op.create_unique_constraint("uq_secura_budget_tenant", "secura_budgets", ["tenant_id"])
    op.create_unique_constraint("uq_secura_principal_tenant_id", "secura_principals", ["tenant_id", "id"])
    op.create_unique_constraint("uq_secura_operation_tenant_id", "secura_operations", ["tenant_id", "id"])
    op.create_check_constraint("ck_secura_principal_role", "secura_principals", "role IN ('agent', 'approver', 'admin')")
    op.create_check_constraint("ck_secura_invoice_positive_amount", "secura_invoices", "amount_minor > 0")
    op.create_check_constraint("ck_secura_budget_bounds", "secura_budgets", "limit_minor >= 0 AND spent_minor >= 0 AND spent_minor <= limit_minor")
    op.create_check_constraint("ck_secura_operation_positive_amount", "secura_operations", "amount_minor > 0")
    op.create_check_constraint("ck_secura_operation_state", "secura_operations", "state IN ('awaiting_approval', 'authorized', 'committed', 'denied', 'expired')")
    op.create_check_constraint("ck_secura_ledger_balanced_positive", "secura_ledger_entries", "debit_minor = credit_minor AND debit_minor > 0")

    op.drop_constraint("secura_invoices_vendor_id_fkey", "secura_invoices", type_="foreignkey")
    op.create_foreign_key(
        "fk_secura_invoice_vendor_tenant", "secura_invoices", "secura_vendors",
        ["tenant_id", "vendor_id"], ["tenant_id", "id"],
    )

    op.drop_constraint("secura_operations_principal_id_fkey", "secura_operations", type_="foreignkey")
    op.drop_constraint("secura_operations_approved_by_fkey", "secura_operations", type_="foreignkey")
    op.create_foreign_key(
        "fk_secura_operation_agent_tenant", "secura_operations", "secura_principals",
        ["tenant_id", "principal_id"], ["tenant_id", "id"],
    )
    op.create_foreign_key(
        "fk_secura_operation_approver_tenant", "secura_operations", "secura_principals",
        ["tenant_id", "approved_by"], ["tenant_id", "id"],
    )
    op.create_foreign_key(
        "fk_secura_operation_invoice_tenant", "secura_operations", "secura_invoices",
        ["tenant_id", "invoice_id"], ["tenant_id", "id"],
    )
    op.create_foreign_key(
        "fk_secura_operation_vendor_tenant", "secura_operations", "secura_vendors",
        ["tenant_id", "vendor_id"], ["tenant_id", "id"],
    )

    op.drop_constraint("secura_ledger_entries_operation_id_fkey", "secura_ledger_entries", type_="foreignkey")
    op.create_foreign_key(
        "fk_secura_ledger_operation_tenant", "secura_ledger_entries", "secura_operations",
        ["tenant_id", "operation_id"], ["tenant_id", "id"],
    )


def downgrade() -> None:
    op.drop_constraint("fk_secura_ledger_operation_tenant", "secura_ledger_entries", type_="foreignkey")
    op.create_foreign_key(
        "secura_ledger_entries_operation_id_fkey", "secura_ledger_entries", "secura_operations",
        ["operation_id"], ["id"],
    )
    op.drop_constraint("fk_secura_operation_vendor_tenant", "secura_operations", type_="foreignkey")
    op.drop_constraint("fk_secura_operation_invoice_tenant", "secura_operations", type_="foreignkey")
    op.drop_constraint("fk_secura_operation_approver_tenant", "secura_operations", type_="foreignkey")
    op.drop_constraint("fk_secura_operation_agent_tenant", "secura_operations", type_="foreignkey")
    op.create_foreign_key(
        "secura_operations_approved_by_fkey", "secura_operations", "secura_principals",
        ["approved_by"], ["id"],
    )
    op.create_foreign_key(
        "secura_operations_principal_id_fkey", "secura_operations", "secura_principals",
        ["principal_id"], ["id"],
    )
    op.drop_constraint("fk_secura_invoice_vendor_tenant", "secura_invoices", type_="foreignkey")
    op.create_foreign_key(
        "secura_invoices_vendor_id_fkey", "secura_invoices", "secura_vendors",
        ["vendor_id"], ["id"],
    )
    op.drop_constraint("ck_secura_ledger_balanced_positive", "secura_ledger_entries", type_="check")
    op.drop_constraint("ck_secura_operation_state", "secura_operations", type_="check")
    op.drop_constraint("ck_secura_operation_positive_amount", "secura_operations", type_="check")
    op.drop_constraint("ck_secura_budget_bounds", "secura_budgets", type_="check")
    op.drop_constraint("ck_secura_invoice_positive_amount", "secura_invoices", type_="check")
    op.drop_constraint("ck_secura_principal_role", "secura_principals", type_="check")
    op.drop_constraint("uq_secura_operation_tenant_id", "secura_operations", type_="unique")
    op.drop_constraint("uq_secura_principal_tenant_id", "secura_principals", type_="unique")
    op.drop_constraint("uq_secura_budget_tenant", "secura_budgets", type_="unique")
