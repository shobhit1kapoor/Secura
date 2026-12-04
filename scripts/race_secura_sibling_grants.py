"""Race separate child grants that consume one shared parent authority budget."""
from __future__ import annotations

import hashlib
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy import select

from secura.capabilities import delegate_grant, issue_root_grant
from secura.db import SessionLocal
from secura.errors import Denied
from secura.finance import initialize_finance_accounts
from secura.kernel import approve_payment, commit_payment, prepare_payment
from secura.models import (
    Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice,
    LedgerEntry, Operation, Principal, Vendor,
)
from secura.signing import create_signing_key


ROUNDS = 10


def principal(tenant: str, name: str, role: str) -> Principal:
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
    )


def run_round(index: int) -> None:
    suffix = f"{index}-{uuid4().hex[:10]}"
    tenant = f"sibling-race-{suffix}"
    root_agent = principal(tenant, "Delegating Agent", "agent")
    child_agents = [principal(tenant, f"Sibling Agent {n}", "agent") for n in (1, 2)]
    approvers = [principal(tenant, f"Sibling Approver {n}", "approver") for n in (1, 2)]
    admin = principal(tenant, "Tenant Admin", "admin")
    invoice_ids = [f"invoice-{suffix}-a", f"invoice-{suffix}-b"]
    now = datetime.now(timezone.utc)

    with SessionLocal.begin() as session:
        session.add_all([root_agent, *child_agents, *approvers, admin])
        session.flush()
        vendor = Vendor(
            id=f"vendor-{suffix}", tenant_id=tenant, name="Sibling Race Vendor",
            destination="synthetic-sibling-race-destination",
        )
        session.add(vendor)
        session.flush()
        session.add_all([
            Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor.id,
                    amount_minor=4000, currency="USD")
            for invoice_id in invoice_ids
        ])
        session.add(Budget(id=f"budget-{suffix}", tenant_id=tenant,
                           limit_minor=10000, spent_minor=0))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=10000)
        root = issue_root_grant(
            session, issuer=admin, subject=root_agent, actions={"invoice.pay"},
            resources=set(invoice_ids), limit_minor=10000,
            expires_at=now + timedelta(minutes=10),
        )
        children = [
            delegate_grant(
                session, delegator=root_agent, parent_id=root.id,
                subject_id=child.id, actions={"invoice.pay"},
                resources={invoice_id}, limit_minor=5000,
                expires_at=now + timedelta(minutes=5),
            )
            for child, invoice_id in zip(child_agents, invoice_ids)
        ]
        operations = [
            prepare_payment(session, principal=child, invoice_id=invoice_id,
                            idempotency_key=f"sibling-{suffix}-operation-{n}")
            for n, (child, invoice_id) in enumerate(zip(child_agents, invoice_ids), 1)
        ]

    for operation, approver in zip(operations, approvers):
        with SessionLocal.begin() as session:
            current_approver = session.get(Principal, approver.id)
            approve_payment(session, operation_id=operation.id, approver=current_approver)

    start = Barrier(len(operations))

    def commit_racer(operation: Operation, actor_id: str) -> dict[str, object]:
        began = time.perf_counter()
        try:
            with SessionLocal.begin() as session:
                actor = session.get(Principal, actor_id)
                start.wait(timeout=10)
                receipt = commit_payment(session, operation_id=operation.id, principal=actor)
                return {"state": "committed", "operation_id": operation.id,
                        "receipt_id": receipt.get("receipt_id"),
                        "elapsed_ms": round((time.perf_counter() - began) * 1000, 2)}
        except Denied as exc:
            return {"state": "denied", "operation_id": operation.id,
                    "code": exc.code,
                    "elapsed_ms": round((time.perf_counter() - began) * 1000, 2)}

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(commit_racer, operation, child.id)
            for operation, child in zip(operations, child_agents)
        ]
        outcomes = [future.result() for future in futures]
    assert all(outcome["state"] == "committed" for outcome in outcomes), outcomes

    with SessionLocal() as session:
        current_root = session.get(CapabilityGrant, root.id)
        current_children = [session.get(CapabilityGrant, child.id) for child in children]
        budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        invoices = session.scalars(select(Invoice).where(Invoice.tenant_id == tenant)).all()
        committed = session.scalars(select(Operation).where(
            Operation.tenant_id == tenant, Operation.state == "committed",
        )).all()
        entries = session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id.is_not(None),
        )).all()
        receipts = session.scalars(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == tenant,
        )).all()
        assert current_root is not None
        assert current_root.spent_minor == 8000 and current_root.delegated_minor == 2000, (
            current_root.spent_minor, current_root.delegated_minor, current_root.limit_minor,
        )
        assert current_root.spent_minor + current_root.delegated_minor <= current_root.limit_minor
        assert all(child is not None and child.spent_minor == 4000 and child.delegated_minor == 0
                   for child in current_children)
        assert budget is not None and budget.spent_minor == 8000
        assert cash is not None and cash.balance_minor == 2000
        assert payable is not None and payable.balance_minor == 0
        assert len(invoices) == len(committed) == len(entries) == len(receipts) == 2
        assert all(invoice.settled for invoice in invoices)
        assert len({receipt.id for receipt in receipts}) == 2

    print(f"PASS round {index:02d}: two sibling grants spent 8,000 total; parent retains 2,000 reserved")


def main() -> None:
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()
    for index in range(1, ROUNDS + 1):
        run_round(index)
    print(f"PASS: {ROUNDS} concurrent sibling-grant schedules conserved shared parent authority")
    print("Synthetic tenants and append-only financial evidence are retained for inspection.")


if __name__ == "__main__":
    main()
