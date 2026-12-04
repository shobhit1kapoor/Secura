"""Add named tenant accounts and balanced double-entry journal postings."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Sequence, Union
from uuid import NAMESPACE_URL, uuid5

from alembic import op
import sqlalchemy as sa


revision: str = "40aa8819c71f"
down_revision: Union[str, Sequence[str], None] = "1c5529ab75f3"
branch_labels = None
depends_on = None


def _id(value: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"secura-finance:{value}"))


def upgrade() -> None:
    op.add_column(
        "secura_budgets",
        sa.Column("currency", sa.String(3), nullable=False, server_default="USD"),
    )
    op.alter_column("secura_ledger_entries", "operation_id", existing_type=sa.String(36), nullable=True)
    op.add_column(
        "secura_ledger_entries",
        sa.Column("entry_kind", sa.String(20), nullable=False, server_default="payment"),
    )
    op.create_check_constraint(
        "ck_secura_ledger_entry_kind", "secura_ledger_entries",
        "entry_kind IN ('opening', 'payment', 'reversal')",
    )
    op.create_unique_constraint(
        "uq_secura_ledger_entry_tenant_id", "secura_ledger_entries", ["tenant_id", "id"],
    )
    op.create_table(
        "secura_finance_accounts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("code", sa.String(40), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("account_type", sa.String(20), nullable=False),
        sa.Column("normal_side", sa.String(10), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("balance_minor", sa.BigInteger(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_finance_account_tenant_id"),
        sa.UniqueConstraint("tenant_id", "code", name="uq_secura_finance_account_code"),
        sa.CheckConstraint("account_type IN ('asset', 'liability', 'equity', 'expense', 'revenue')", name="ck_secura_finance_account_type"),
        sa.CheckConstraint("normal_side IN ('debit', 'credit')", name="ck_secura_finance_account_normal_side"),
        sa.CheckConstraint("balance_minor >= 0", name="ck_secura_finance_account_nonnegative"),
        sa.ForeignKeyConstraint(["tenant_id"], ["secura_budgets.tenant_id"], name="fk_secura_finance_account_budget_tenant"),
    )
    op.create_index("ix_secura_finance_accounts_tenant_id", "secura_finance_accounts", ["tenant_id"])
    op.create_table(
        "secura_ledger_postings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("entry_id", sa.String(36), nullable=False),
        sa.Column("account_id", sa.String(36), nullable=False),
        sa.Column("side", sa.String(10), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(3), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id", "entry_id"], ["secura_ledger_entries.tenant_id", "secura_ledger_entries.id"], name="fk_secura_ledger_posting_entry"),
        sa.ForeignKeyConstraint(["tenant_id", "account_id"], ["secura_finance_accounts.tenant_id", "secura_finance_accounts.id"], name="fk_secura_ledger_posting_account"),
        sa.CheckConstraint("side IN ('debit', 'credit')", name="ck_secura_ledger_posting_side"),
        sa.CheckConstraint("amount_minor > 0", name="ck_secura_ledger_posting_amount"),
    )
    op.create_index("ix_secura_ledger_postings_tenant_id", "secura_ledger_postings", ["tenant_id"])

    bind = op.get_bind()
    budgets = bind.execute(sa.text(
        "SELECT tenant_id, limit_minor, currency FROM secura_budgets ORDER BY tenant_id"
    )).mappings().all()
    for budget in budgets:
        tenant_id, currency = budget["tenant_id"], budget["currency"]
        mismatched = bind.execute(sa.text(
            "SELECT id, currency FROM secura_invoices WHERE tenant_id=:tenant AND currency<>:currency LIMIT 1"
        ), {"tenant": tenant_id, "currency": currency}).mappings().first()
        if mismatched:
            raise RuntimeError(
                f"Tenant {tenant_id!r} has invoice {mismatched['id']!r} in {mismatched['currency']}; "
                f"budget currency is {currency}. Resolve the currency mismatch before migrating."
            )
        payable = bind.execute(sa.text(
            "SELECT COALESCE(SUM(amount_minor),0) FROM secura_invoices WHERE tenant_id=:tenant"
        ), {"tenant": tenant_id}).scalar_one()
        cash = budget["limit_minor"]
        accounts = [
            ("operating_cash", "Operating cash", "asset", "debit", cash),
            ("accounts_payable", "Accounts payable", "liability", "credit", payable),
            ("invoice_expense", "Invoice expense", "expense", "debit", payable),
            ("opening_equity", "Opening equity", "equity", "credit", cash),
        ]
        ids = {}
        for code, name, account_type, normal_side, balance in accounts:
            account_id = _id(f"{tenant_id}:{code}")
            ids[code] = account_id
            bind.execute(sa.text(
                "INSERT INTO secura_finance_accounts "
                "(id,tenant_id,code,name,account_type,normal_side,currency,balance_minor,active,created_at) "
                "VALUES (:id,:tenant,:code,:name,:type,:side,:currency,:balance,true,:created)"
            ), {"id": account_id, "tenant": tenant_id, "code": code, "name": name,
                "type": account_type, "side": normal_side, "currency": currency,
                "balance": balance, "created": datetime.now(timezone.utc)})
        opening_total = cash + payable
        if opening_total:
            entry_id = _id(f"{tenant_id}:opening:{currency}")
            created = datetime.now(timezone.utc)
            bind.execute(sa.text(
                "INSERT INTO secura_ledger_entries "
                "(id,tenant_id,operation_id,debit_minor,credit_minor,currency,entry_kind,created_at) "
                "VALUES (:id,:tenant,NULL,:amount,:amount,:currency,'opening',:created)"
            ), {"id": entry_id, "tenant": tenant_id, "amount": opening_total,
                "currency": currency, "created": created})
            lines = []
            if cash:
                lines.extend([(ids["operating_cash"], "debit", cash), (ids["opening_equity"], "credit", cash)])
            if payable:
                lines.extend([(ids["invoice_expense"], "debit", payable), (ids["accounts_payable"], "credit", payable)])
            for index, (account_id, side, amount) in enumerate(lines):
                bind.execute(sa.text(
                    "INSERT INTO secura_ledger_postings "
                    "(id,tenant_id,entry_id,account_id,side,amount_minor,currency,created_at) "
                    "VALUES (:id,:tenant,:entry,:account,:side,:amount,:currency,:created)"
                ), {"id": _id(f"{tenant_id}:opening:{currency}:{index}"),
                    "tenant": tenant_id, "entry": entry_id, "account": account_id,
                    "side": side, "amount": amount, "currency": currency,
                    "created": created})

    payments = bind.execute(sa.text(
        "SELECT e.id, e.tenant_id, e.debit_minor, e.currency, e.created_at "
        "FROM secura_ledger_entries e WHERE e.operation_id IS NOT NULL"
    )).mappings().all()
    for entry in payments:
        tenant, currency, amount = entry["tenant_id"], entry["currency"], entry["debit_minor"]
        cash_id = _id(f"{tenant}:operating_cash")
        payable_id = _id(f"{tenant}:accounts_payable")
        for index, (account_id, side) in enumerate(((payable_id, "debit"), (cash_id, "credit"))):
            bind.execute(sa.text(
                "INSERT INTO secura_ledger_postings "
                "(id,tenant_id,entry_id,account_id,side,amount_minor,currency,created_at) "
                "VALUES (:id,:tenant,:entry,:account,:side,:amount,:currency,:created)"
            ), {"id": _id(f"{entry['id']}:payment:{index}"), "tenant": tenant,
                "entry": entry["id"], "account": account_id, "side": side,
                "amount": amount, "currency": currency, "created": entry["created_at"]})
    totals = bind.execute(sa.text(
        "SELECT tenant_id, currency, SUM(debit_minor) AS paid "
        "FROM secura_ledger_entries WHERE operation_id IS NOT NULL GROUP BY tenant_id,currency"
    )).mappings().all()
    for total in totals:
        for code in ("operating_cash", "accounts_payable"):
            bind.execute(sa.text(
                "UPDATE secura_finance_accounts SET balance_minor=balance_minor-:paid "
                "WHERE tenant_id=:tenant AND code=:code AND currency=:currency"
            ), {"paid": total["paid"], "tenant": total["tenant_id"],
                "code": code, "currency": total["currency"]})


def downgrade() -> None:
    op.drop_index("ix_secura_ledger_postings_tenant_id", table_name="secura_ledger_postings")
    op.drop_table("secura_ledger_postings")
    op.drop_index("ix_secura_finance_accounts_tenant_id", table_name="secura_finance_accounts")
    op.drop_table("secura_finance_accounts")
    op.drop_constraint("ck_secura_ledger_entry_kind", "secura_ledger_entries", type_="check")
    op.drop_constraint("uq_secura_ledger_entry_tenant_id", "secura_ledger_entries", type_="unique")
    op.drop_column("secura_ledger_entries", "entry_kind")
    op.alter_column("secura_ledger_entries", "operation_id", existing_type=sa.String(36), nullable=False)
    op.drop_column("secura_budgets", "currency")
