"""Race two authorized payments against one conserved capability budget."""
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

from sqlalchemy import select

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.errors import Denied
from secura.finance import initialize_finance_accounts
from secura.kernel import approve_payment, commit_payment, prepare_payment
from secura.models import Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice, LedgerEntry, LedgerPosting, Operation, Principal, Vendor
from secura.signing import create_signing_key


def main() -> None:
    suffix = uuid4().hex[:12]
    tenant = f"race-{suffix}"
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()

    agent_token = secrets.token_urlsafe(32)
    with SessionLocal.begin() as session:
        agent = Principal(tenant_id=tenant, name="Race Agent", role="agent",
                          token_digest=hashlib.sha256(agent_token.encode()).hexdigest())
        approvers = [
            Principal(tenant_id=tenant, name=f"Race Approver {index}", role="approver",
                      token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest())
            for index in range(2)
        ]
        admin = Principal(tenant_id=tenant, name="Race Owner", role="admin",
                          token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest())
        session.add_all([agent, *approvers, admin])
        session.flush()
        invoice_ids = [f"invoice-{suffix}-a", f"invoice-{suffix}-b"]
        vendor = Vendor(id=f"vendor-{suffix}", tenant_id=tenant, name="Race Vendor", destination="synthetic-race-destination")
        session.add(vendor)
        session.flush()
        session.add_all([
            Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor.id, amount_minor=7000, currency="USD")
            for invoice_id in invoice_ids
        ])
        session.add(Budget(id=f"budget-{suffix}", tenant_id=tenant, limit_minor=10000, spent_minor=0))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant)
        grant = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay"}, resources=set(invoice_ids),
            limit_minor=10000, expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        )
        operations = [
            prepare_payment(
                session, principal=agent, invoice_id=invoice_id,
                idempotency_key=f"race-{suffix}-operation-{index:02d}",
            )
            for index, invoice_id in enumerate(invoice_ids)
        ]

    try:
        for operation, approver in zip(operations, approvers):
            with SessionLocal.begin() as session:
                current_approver = session.get(Principal, approver.id)
                approve_payment(session, operation_id=operation.id, approver=current_approver)

        start = Barrier(len(operations))

        def commit_racer(operation_id: str):
            began = time.perf_counter()
            try:
                with SessionLocal.begin() as session:
                    current_agent = session.get(Principal, agent.id)
                    start.wait(timeout=10)
                    outcome = commit_payment(session, operation_id=operation_id, principal=current_agent)
                    return {"state": "committed", "operation_id": operation_id, "outcome": outcome,
                            "elapsed_ms": round((time.perf_counter() - began) * 1000, 2)}
            except Denied as exc:
                return {"state": "denied", "operation_id": operation_id, "code": exc.code,
                        "elapsed_ms": round((time.perf_counter() - began) * 1000, 2)}

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(commit_racer, [operation.id for operation in operations]))

        committed = [outcome for outcome in outcomes if outcome["state"] == "committed"]
        denied = [outcome for outcome in outcomes if outcome["state"] == "denied"]
        assert len(committed) == 1 and len(denied) == 1, outcomes
        assert denied[0]["code"] == "BUDGET_EXHAUSTED", outcomes

        with SessionLocal() as session:
            invoices = session.scalars(select(Invoice).where(Invoice.tenant_id == tenant)).all()
            budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
            current_grant = session.get(CapabilityGrant, grant.id)
            ledgers = session.scalars(select(LedgerEntry).where(
                LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id.is_not(None),
            )).all()
            receipts = session.scalars(select(ExecutionReceipt).where(ExecutionReceipt.tenant_id == tenant)).all()
            states = session.scalars(select(Operation.state).where(Operation.tenant_id == tenant)).all()
            assert sum(invoice.settled for invoice in invoices) == 1
            assert budget is not None and budget.spent_minor == 7000
            assert current_grant is not None and current_grant.spent_minor == 7000
            assert len(ledgers) == len(receipts) == 1
            cash = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
            ))
            payable = session.scalar(select(FinanceAccount).where(
                FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
            ))
            assert cash is not None and cash.balance_minor == 3000
            assert payable is not None and payable.balance_minor == 7000
            assert sorted(states) == ["authorized", "committed"]
        print("PASS: two concurrent authorized commits preserved the shared 10,000-unit ceiling")
        for outcome in outcomes:
            print(f"{outcome['state'].upper()}: {outcome['operation_id']} | {outcome.get('code', 'receipt issued')} | {outcome['elapsed_ms']} ms")
    finally:
        # Keep the isolated synthetic tenant. PostgreSQL now rejects changes to
        # journal entries/postings; deleting dependent finance state would make
        # the evidence incomplete rather than cleaning up a meaningful artifact.
        pass


if __name__ == "__main__":
    main()
