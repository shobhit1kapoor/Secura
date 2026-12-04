"""Exercise payment transaction recovery across process death boundaries.

This harness uses synthetic tenants and terminates a child process with
``os._exit``. It intentionally retains the isolated ledger evidence.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy import select

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.finance import initialize_finance_accounts
from secura.kernel import approve_payment, commit_payment, prepare_payment
from secura.models import (
    Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice,
    LedgerEntry, Operation, Principal, Vendor,
)
from secura.signing import create_signing_key


def _crash_worker(operation_id: str, principal_id: str, stage: str) -> None:
    if stage == "before-commit":
        session = SessionLocal()
        try:
            principal = session.get(Principal, principal_id)
            if principal is None:
                os._exit(90)
            commit_payment(session, operation_id=operation_id, principal=principal)
            # Simulates the process dying after all writes have been staged but
            # before the caller commits the transaction.
            os._exit(71)
        except BaseException:
            os._exit(91)
    if stage == "after-commit":
        try:
            with SessionLocal.begin() as session:
                principal = session.get(Principal, principal_id)
                if principal is None:
                    os._exit(90)
                commit_payment(session, operation_id=operation_id, principal=principal)
            # Simulates a lost response after PostgreSQL made the transaction
            # durable but before the caller could receive its result.
            os._exit(72)
        except BaseException:
            os._exit(92)
    os._exit(93)


def _assert_payment_state(tenant: str, operation_ids: list[str], expected_spend: int) -> None:
    with SessionLocal() as session:
        operations = session.scalars(select(Operation).where(
            Operation.tenant_id == tenant,
            Operation.id.in_(operation_ids),
        )).all()
        receipts = session.scalars(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == tenant,
            ExecutionReceipt.operation_id.in_(operation_ids),
        )).all()
        entries = session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == tenant,
            LedgerEntry.operation_id.in_(operation_ids),
        )).all()
        budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
        grant = session.scalar(select(CapabilityGrant).where(CapabilityGrant.tenant_id == tenant))
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        invoices = session.scalars(select(Invoice).where(
            Invoice.tenant_id == tenant,
        )).all()
        assert budget is not None and budget.spent_minor == expected_spend
        assert grant is not None and grant.spent_minor == expected_spend
        assert cash is not None and payable is not None
        assert cash.balance_minor == 100_000 - expected_spend
        assert payable.balance_minor == 6000 - expected_spend
        assert len(receipts) == len(entries) == sum(op.state == "committed" for op in operations)
        assert all(invoice.settled == (invoice.id in {
            op.invoice_id for op in operations if op.state == "committed"
        }) for invoice in invoices)


def main() -> None:
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        _crash_worker(sys.argv[2], sys.argv[3], os.environ["SECURA_CRASH_STAGE"])
        return

    suffix = uuid4().hex[:12]
    tenant = f"crash-{suffix}"
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()

    def principal(name: str, role: str) -> Principal:
        return Principal(
            tenant_id=tenant, name=name, role=role,
            token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
        )

    agent, approver, admin = principal("Crash Agent", "agent"), principal("Crash Approver", "approver"), principal("Crash Owner", "admin")
    invoice_ids = [f"invoice-{suffix}-before", f"invoice-{suffix}-after"]
    with SessionLocal.begin() as session:
        session.add_all([agent, approver, admin])
        session.flush()
        vendor = Vendor(id=f"vendor-{suffix}", tenant_id=tenant, name="Crash Test Vendor", destination="synthetic-crash-destination")
        session.add(vendor)
        session.flush()
        session.add_all([
            Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor.id, amount_minor=3000, currency="USD")
            for invoice_id in invoice_ids
        ])
        session.add(Budget(id=f"budget-{suffix}", tenant_id=tenant, limit_minor=10000, spent_minor=0))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=100_000)
        grant = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay"}, resources=set(invoice_ids),
            limit_minor=10000, expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        operations = [
            prepare_payment(session, principal=agent, invoice_id=invoice_id,
                            idempotency_key=f"crash-{suffix}-operation-{index:02d}")
            for index, invoice_id in enumerate(invoice_ids)
        ]

    for operation in operations:
        with SessionLocal.begin() as session:
            current_approver = session.get(Principal, approver.id)
            approve_payment(session, operation_id=operation.id, approver=current_approver)

    script = str(Path(__file__).resolve())
    python = sys.executable

    # Transaction abort window: the operation stays authorized and every
    # protected balance, journal row and receipt remains untouched.
    env = dict(os.environ, SECURA_CRASH_STAGE="before-commit")
    before = subprocess.run([python, script, "--worker", operations[0].id, agent.id], env=env, check=False)
    assert before.returncode == 71, f"unexpected pre-commit worker exit: {before.returncode}"
    for _ in range(50):
        try:
            _assert_payment_state(tenant, [op.id for op in operations], 0)
            break
        except AssertionError:
            if _ < 49:
                time.sleep(0.1)
            else:
                raise
    with SessionLocal.begin() as session:
        retry_agent = session.get(Principal, agent.id)
        retry_result = commit_payment(session, operation_id=operations[0].id, principal=retry_agent)
    _assert_payment_state(tenant, [op.id for op in operations], 3000)

    # Lost-response window: the transaction is durable, and replaying the
    # already committed operation returns its stored result without new effects.
    env = dict(os.environ, SECURA_CRASH_STAGE="after-commit")
    after = subprocess.run([python, script, "--worker", operations[1].id, agent.id], env=env, check=False)
    assert after.returncode == 72, f"unexpected post-commit worker exit: {after.returncode}"
    _assert_payment_state(tenant, [op.id for op in operations], 6000)
    with SessionLocal.begin() as session:
        retry_agent = session.get(Principal, agent.id)
        replay_result = commit_payment(session, operation_id=operations[1].id, principal=retry_agent)
    _assert_payment_state(tenant, [op.id for op in operations], 6000)
    assert retry_result["operation_id"] == operations[0].id
    assert replay_result["operation_id"] == operations[1].id
    print("PASS: pre-commit process death rolled back every payment effect and authorized retry committed once")
    print("PASS: post-commit process death preserved one journal/receipt and idempotent retry returned the stored result")
    print(f"TENANT: {tenant} | GRANT: {grant.id} | PAYMENTS: {', '.join(op.id for op in operations)}")


if __name__ == "__main__":
    main()
