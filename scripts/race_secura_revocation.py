"""Verify the database-lock ordering between capability revocation and commit."""
from __future__ import annotations

import hashlib
import os
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy import func, select, text

from secura.capabilities import issue_root_grant, revoke_grant
from secura.db import SessionLocal
from secura.errors import Denied
from secura.finance import initialize_finance_accounts
from secura.kernel import approve_payment, commit_payment, prepare_payment
from secura.models import (
    Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice,
    LedgerEntry, Operation, Principal, Vendor,
)
from secura.signing import create_signing_key


def _principal(tenant: str, name: str, role: str) -> Principal:
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
    )


def _setup(label: str, *, ttl_seconds: int = 600) -> tuple[str, Principal, Principal, str, str, str]:
    tenant = f"revoke-race-{label}-{uuid4().hex[:10]}"
    agent = _principal(tenant, "Revocation Race Agent", "agent")
    approver = _principal(tenant, "Revocation Race Approver", "approver")
    admin = _principal(tenant, "Revocation Race Admin", "admin")
    invoice_id = f"invoice-{uuid4().hex}"
    with SessionLocal.begin() as session:
        session.add_all([agent, approver, admin])
        session.flush()
        vendor = Vendor(id=f"vendor-{uuid4().hex}", tenant_id=tenant,
                        name="Revocation Race Vendor", destination="synthetic-revocation-destination")
        session.add(vendor)
        session.flush()
        session.add(Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor.id,
                            amount_minor=3000, currency="USD"))
        session.add(Budget(id=f"budget-{uuid4().hex}", tenant_id=tenant,
                           limit_minor=10000, spent_minor=0))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=10000)
        grant = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay"},
            resources={invoice_id}, limit_minor=10000,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds),
        )
        operation = prepare_payment(
            session, principal=agent, invoice_id=invoice_id,
            idempotency_key=f"revoke-race-{uuid4().hex}-operation",
        )
    with SessionLocal.begin() as session:
        current_approver = session.get(Principal, approver.id)
        approve_payment(session, operation_id=operation.id, approver=current_approver)
    return tenant, agent, admin, grant.id, operation.id, invoice_id


def _set_application_name(session, name: str) -> None:
    session.execute(select(func.set_config("application_name", name, True)))


def _wait_until_lock_wait(application_name: str, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with SessionLocal() as session:
            waiting = session.execute(text(
                "SELECT wait_event_type FROM pg_stat_activity "
                "WHERE application_name = :name AND state = 'active'"
            ), {"name": application_name}).scalar_one_or_none()
        if waiting == "Lock":
            return
        time.sleep(0.025)
    raise TimeoutError(f"PostgreSQL did not report {application_name!r} waiting on a lock")


def _verify_state(tenant: str, grant_id: str, operation_id: str,
                  invoice_id: str, committed: bool) -> None:
    with SessionLocal() as session:
        grant = session.get(CapabilityGrant, grant_id)
        operation = session.get(Operation, operation_id)
        invoice = session.get(Invoice, invoice_id)
        budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        ledger_count = session.scalar(select(func.count(LedgerEntry.id)).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id == operation_id,
        ))
        receipt_count = session.scalar(select(func.count(ExecutionReceipt.id)).where(
            ExecutionReceipt.tenant_id == tenant, ExecutionReceipt.operation_id == operation_id,
        ))
        assert grant is not None and grant.revoked_at is not None
        assert operation is not None and invoice is not None and budget is not None
        assert cash is not None and payable is not None
        if committed:
            assert operation.state == "committed" and invoice.settled
            assert budget.spent_minor == grant.spent_minor == 3000
            assert cash.balance_minor == 7000 and payable.balance_minor == 0
            assert ledger_count == receipt_count == 1
        else:
            assert operation.state == "authorized" and not invoice.settled
            assert budget.spent_minor == grant.spent_minor == 0
            assert cash.balance_minor == 10000 and payable.balance_minor == 3000
            assert ledger_count == receipt_count == 0


def _verify_expiry_state(tenant: str, grant_id: str, operation_id: str,
                         invoice_id: str) -> None:
    with SessionLocal() as session:
        grant = session.get(CapabilityGrant, grant_id)
        operation = session.get(Operation, operation_id)
        invoice = session.get(Invoice, invoice_id)
        budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "operating_cash",
        ))
        payable = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == tenant, FinanceAccount.code == "accounts_payable",
        ))
        ledger_count = session.scalar(select(func.count(LedgerEntry.id)).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id == operation_id,
        ))
        receipt_count = session.scalar(select(func.count(ExecutionReceipt.id)).where(
            ExecutionReceipt.tenant_id == tenant, ExecutionReceipt.operation_id == operation_id,
        ))
        database_now = session.scalar(select(func.clock_timestamp()))
        assert grant is not None and grant.revoked_at is None and grant.expires_at <= database_now
        assert operation is not None and operation.state == "authorized"
        assert invoice is not None and not invoice.settled
        assert budget is not None and budget.spent_minor == 0
        assert cash is not None and cash.balance_minor == 10000
        assert payable is not None and payable.balance_minor == 3000
        assert ledger_count == receipt_count == 0


def _revoke_wins() -> None:
    tenant, agent, admin, grant_id, operation_id, invoice_id = _setup("revoke-first")
    lock_held, commit_attempting = Event(), Event()
    app_name = f"secura-commit-rf-{uuid4().hex[:10]}"

    def hold_and_revoke() -> None:
        with SessionLocal.begin() as session:
            actor = session.get(Principal, admin.id)
            session.scalar(select(CapabilityGrant).where(
                CapabilityGrant.id == grant_id,
                CapabilityGrant.tenant_id == tenant,
            ).with_for_update())
            lock_held.set()
            if not commit_attempting.wait(10):
                raise TimeoutError("Commit worker did not start")
            _wait_until_lock_wait(app_name)
            revoke_grant(session, actor=actor, grant_id=grant_id)

    def try_commit() -> str:
        try:
            with SessionLocal.begin() as session:
                _set_application_name(session, app_name)
                actor = session.get(Principal, agent.id)
                if not lock_held.wait(10):
                    raise TimeoutError("Revocation did not acquire its grant lock")
                commit_attempting.set()
                commit_payment(session, operation_id=operation_id, principal=actor)
            return "committed"
        except Denied as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        revoke_future = pool.submit(hold_and_revoke)
        commit_future = pool.submit(try_commit)
        result = commit_future.result(timeout=20)
        revoke_future.result(timeout=20)
    assert result == "AUTHORITY_REVOKED", result
    _verify_state(tenant, grant_id, operation_id, invoice_id, committed=False)
    print("PASS: revocation locked first; waiting payment commit was denied with no protected effects")


def _commit_wins() -> None:
    tenant, agent, admin, grant_id, operation_id, invoice_id = _setup("commit-first")
    effect_staged, release_commit, revoke_attempting = Event(), Event(), Event()
    commit_app_name = f"secura-commit-cf-{uuid4().hex[:10]}"
    revoke_app_name = f"secura-revoke-cf-{uuid4().hex[:10]}"

    def stage_commit() -> dict[str, object]:
        with SessionLocal.begin() as session:
            _set_application_name(session, commit_app_name)
            actor = session.get(Principal, agent.id)
            result = commit_payment(session, operation_id=operation_id, principal=actor)
            effect_staged.set()
            if not release_commit.wait(10):
                raise TimeoutError("Commit was not released to finish")
            return result

    def revoke_after_commit_lock() -> None:
        if not effect_staged.wait(10):
            raise TimeoutError("Commit did not stage its effect")
        with SessionLocal.begin() as session:
            _set_application_name(session, revoke_app_name)
            actor = session.get(Principal, admin.id)
            revoke_attempting.set()
            revoke_grant(session, actor=actor, grant_id=grant_id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        commit_future = pool.submit(stage_commit)
        revoke_future = pool.submit(revoke_after_commit_lock)
        if not revoke_attempting.wait(10):
            raise TimeoutError("Revocation worker did not start")
        _wait_until_lock_wait(revoke_app_name)
        release_commit.set()
        result = commit_future.result(timeout=20)
        revoke_future.result(timeout=20)
    assert result.get("operation_id") == operation_id
    _verify_state(tenant, grant_id, operation_id, invoice_id, committed=True)
    print("PASS: payment commit locked first; it committed exactly once before revocation took effect")


def _expiry_during_wait_denies() -> None:
    tenant, agent, _, grant_id, operation_id, invoice_id = _setup("expiry-wait", ttl_seconds=5)
    with SessionLocal() as session:
        expires_at = session.get(CapabilityGrant, grant_id).expires_at
    lock_held, commit_attempting = Event(), Event()
    app_name = f"secura-expiry-wait-{uuid4().hex[:10]}"

    def hold_until_expiry() -> None:
        with SessionLocal.begin() as session:
            session.scalar(select(CapabilityGrant).where(
                CapabilityGrant.id == grant_id,
                CapabilityGrant.tenant_id == tenant,
            ).with_for_update())
            lock_held.set()
            if not commit_attempting.wait(10):
                raise TimeoutError("Commit worker did not start")
            _wait_until_lock_wait(app_name)
            while True:
                database_now = session.scalar(select(func.clock_timestamp()))
                if database_now >= expires_at:
                    break
                time.sleep(0.025)

    def try_commit() -> str:
        try:
            with SessionLocal.begin() as session:
                _set_application_name(session, app_name)
                actor = session.get(Principal, agent.id)
                if not lock_held.wait(10):
                    raise TimeoutError("Grant lock was not acquired")
                commit_attempting.set()
                commit_payment(session, operation_id=operation_id, principal=actor)
            return "committed"
        except Denied as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        lock_future = pool.submit(hold_until_expiry)
        commit_future = pool.submit(try_commit)
        result = commit_future.result(timeout=20)
        lock_future.result(timeout=20)
    assert result == "AUTHORITY_REVOKED", result
    _verify_expiry_state(tenant, grant_id, operation_id, invoice_id)
    print("PASS: grant expired during a lock wait; commit refreshed time after locking and made no effects")


def main() -> None:
    signing_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not signing_path.exists():
        create_signing_key()
    _revoke_wins()
    _commit_wins()
    _expiry_during_wait_denies()
    print("PASS: revocation ordering and grant expiry were enforced at PostgreSQL lock-admission boundaries")


if __name__ == "__main__":
    main()
