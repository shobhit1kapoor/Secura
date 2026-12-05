"""Ensure the local synthetic demo has one fresh pending approval to review."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.finance import create_invoice
from secura.kernel import prepare_payment
from secura.models import Budget, FinanceAccount, Operation, Principal

TENANT_ID = "secura-demo"
SCENARIO_AMOUNT_MINOR = 125_000


def ensure_demo_scenario() -> str:
    if os.getenv("SECURA_DEMO_MODE") != "1" or os.getenv("SECURA_DEMO_TENANT_ID") != TENANT_ID:
        raise SystemExit("This helper is only for the configured local synthetic demo.")

    with SessionLocal.begin() as session:
        pending = session.scalar(select(Operation.id).where(
            Operation.tenant_id == TENANT_ID,
            Operation.state == "awaiting_approval",
        ).limit(1))
        if pending:
            return "ready"

        principals = session.scalars(select(Principal).where(
            Principal.tenant_id == TENANT_ID,
            Principal.name.in_(("Procurement Agent", "Workspace Owner")),
            Principal.active.is_(True),
        )).all()
        by_name = {principal.name: principal for principal in principals}
        agent = by_name.get("Procurement Agent")
        admin = by_name.get("Workspace Owner")
        if agent is None or agent.role != "agent" or admin is None or admin.role != "admin":
            raise RuntimeError("The configured synthetic demo identities are incomplete.")

        budget = session.scalar(select(Budget).where(Budget.tenant_id == TENANT_ID).with_for_update())
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == TENANT_ID,
            FinanceAccount.code == "operating_cash",
            FinanceAccount.active.is_(True),
        ).with_for_update())
        if budget is None or cash is None:
            raise RuntimeError("The synthetic demo finance workspace is incomplete.")
        amount_minor = min(SCENARIO_AMOUNT_MINOR, budget.limit_minor - budget.spent_minor, cash.balance_minor)
        if amount_minor <= 0:
            raise RuntimeError("The synthetic demo has no remaining budget or cash for an approval scenario.")

        unique = uuid4().hex
        invoice = create_invoice(
            session, actor=admin, vendor_id="vendor-01", amount_minor=amount_minor,
            currency=budget.currency, idempotency_key=f"secura-demo-refresh-{unique}",
        )
        issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay", "invoice.read"},
            resources={invoice.id}, limit_minor=amount_minor,
            expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
        )
        prepare_payment(
            session, principal=agent, invoice_id=invoice.id,
            idempotency_key=f"secura-demo-approval-{unique}",
        )
    return "created"


if __name__ == "__main__":
    result = ensure_demo_scenario()
    print("Synthetic approval scenario is ready." if result == "ready"
          else "Created a fresh synthetic approval scenario.")
