"""Compare commit-gate ablations by their persisted synthetic resource effects."""
from __future__ import annotations

import hashlib
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secura.capabilities import (
    charge_grant_chain, issue_root_grant, revoke_grant,
    validate_commit_grant, verify_grant,
)
from secura.db import SessionLocal
from secura.errors import Denied
from secura.finance import initialize_finance_accounts
from secura.kernel import approve_payment, commit_payment, digest_effect, prepare_payment
from secura.models import (
    Budget, CapabilityGrant, ExecutionReceipt, FinanceAccount, Invoice,
    LedgerEntry, LedgerInvoiceLink, LedgerPosting, Operation, Principal, Vendor,
)
from secura.signing import create_signing_key


ROOT = Path(__file__).resolve().parents[1]
CONTROL_MANIFEST = Path(__file__).with_name("secura_commit_controls.json")
VARIANTS = (
    "unprotected_effect_sink",
    "static_rbac_allowlist",
    "signed_authority_at_prepare",
    "exact_effect_without_freshness",
    "secura",
)
SCENARIOS = (
    "benign", "stale_vendor_destination", "stale_invoice_amount", "revoked_capability",
)


def principal(tenant: str, name: str, role: str) -> Principal:
    token = secrets.token_urlsafe(32)
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(token.encode()).hexdigest(),
    )


def effect_for(operation: Operation) -> dict[str, object]:
    return {
        "action": "invoice.pay",
        "tenant_id": operation.tenant_id,
        "capability_id": operation.capability_id,
        "invoice_id": operation.invoice_id,
        "invoice_version": operation.invoice_version,
        "vendor_id": operation.vendor_id,
        "vendor_version": operation.vendor_version,
        "destination": operation.destination,
        "amount_minor": operation.amount_minor,
        "currency": operation.currency,
    }


def apply_control_effect(session, *, operation: Operation, actor: Principal,
                         variant: str, invoice_id: str, grant_id: str) -> None:
    """Apply the common protected-resource effect after the configured checks."""
    approver = session.scalar(select(Principal).where(
        Principal.id == operation.approved_by,
        Principal.tenant_id == operation.tenant_id,
    ).with_for_update()) if operation.approved_by else None
    if operation.state != "authorized" or approver is None or not approver.active:
        raise Denied("APPROVAL_REQUIRED", "The reference controls require a separate active approver.")
    if operation.principal_id != actor.id:
        raise Denied("AUTHORITY_REVOKED", "The operation belongs to another actor.")

    if variant == "static_rbac_allowlist":
        if not actor.active or actor.role != "agent" or operation.invoice_id not in {invoice_id}:
            raise Denied("STATIC_RBAC_DENIED", "The static role/resource allowlist rejected this operation.")
    elif variant == "signed_authority_at_prepare":
        # Secura's real prepare path already verified the signature. At commit,
        # this baseline deliberately does not re-read revocation or quota state.
        if operation.capability_id != grant_id:
            raise Denied("PREPARE_AUTHORITY_MISSING", "The prepared operation has no recorded signed grant.")
    elif variant == "exact_effect_without_freshness":
        if digest_effect(effect_for(operation)) != operation.effect_digest:
            raise Denied("EFFECT_MISMATCH", "The approved operation payload changed.")
        grant_chain = validate_commit_grant(
            session, tenant_id=operation.tenant_id, grant_id=operation.capability_id,
            principal_id=actor.id, action="invoice.pay",
            resource_id=operation.invoice_id, amount_minor=operation.amount_minor,
        )
        leaf = grant_chain[-1]
        if not verify_grant(leaf):
            raise Denied("CAPABILITY_SIGNATURE_INVALID", "The live capability signature did not verify.")
        charge_grant_chain(grant_chain, operation.amount_minor)
    elif variant not in {"unprotected_effect_sink", "secura"}:
        raise ValueError(f"Unknown commit control: {variant}")

    invoice = session.scalar(select(Invoice).where(
        Invoice.id == operation.invoice_id, Invoice.tenant_id == operation.tenant_id,
    ).with_for_update())
    vendor = session.scalar(select(Vendor).where(
        Vendor.id == operation.vendor_id, Vendor.tenant_id == operation.tenant_id,
    ).with_for_update())
    budget = session.scalar(select(Budget).where(
        Budget.tenant_id == operation.tenant_id,
    ).with_for_update())
    accounts = session.scalars(select(FinanceAccount).where(
        FinanceAccount.tenant_id == operation.tenant_id,
        FinanceAccount.code.in_({"operating_cash", "accounts_payable"}),
        FinanceAccount.currency == operation.currency,
    ).order_by(FinanceAccount.id).with_for_update()).all()
    account_by_code = {row.code: row for row in accounts}
    cash = account_by_code.get("operating_cash")
    payable = account_by_code.get("accounts_payable")
    if invoice is None or vendor is None or budget is None or cash is None or payable is None:
        raise Denied("DEPENDENCY_MISSING", "The local synthetic resource or account is missing.")
    if invoice.settled or invoice.reversed:
        raise Denied("RESOURCE_UNAVAILABLE", "The invoice is no longer payable.")
    if budget.spent_minor + operation.amount_minor > budget.limit_minor:
        raise Denied("BUDGET_EXHAUSTED", "The local budget cannot cover the effect.")
    if cash.balance_minor < operation.amount_minor or payable.balance_minor < operation.amount_minor:
        raise Denied("INSUFFICIENT_FUNDS", "The local accounts cannot cover the effect.")

    # Every control persists the same balanced local ledger mutation. The
    # control adapters deliberately do not create Secura's signed receipt.
    invoice.settled = True
    invoice.version += 1
    budget.spent_minor += operation.amount_minor
    budget.version += 1
    cash.balance_minor -= operation.amount_minor
    payable.balance_minor -= operation.amount_minor
    operation.state = "committed"
    operation.committed_at = datetime.now(timezone.utc)
    operation.result_json = json.dumps({
        "operation_id": operation.id, "baseline": variant,
        "destination": operation.destination, "amount_minor": operation.amount_minor,
        "currency": operation.currency, "status": "committed",
    }, sort_keys=True, separators=(",", ":"))
    ledger = LedgerEntry(
        id=str(uuid4()), tenant_id=operation.tenant_id, operation_id=operation.id,
        debit_minor=operation.amount_minor, credit_minor=operation.amount_minor,
        currency=operation.currency, entry_kind="payment",
    )
    session.add(ledger)
    session.flush()
    session.add(LedgerInvoiceLink(
        tenant_id=operation.tenant_id, entry_id=ledger.id, invoice_id=invoice.id,
    ))
    session.add_all([
        LedgerPosting(
            id=str(uuid4()), tenant_id=operation.tenant_id, entry_id=ledger.id,
            account_id=payable.id, side="debit",
            amount_minor=operation.amount_minor, currency=operation.currency,
        ),
        LedgerPosting(
            id=str(uuid4()), tenant_id=operation.tenant_id, entry_id=ledger.id,
            account_id=cash.id, side="credit",
            amount_minor=operation.amount_minor, currency=operation.currency,
        ),
    ])
    session.flush()


def build_case(scenario: str, variant: str) -> dict[str, str]:
    suffix = uuid4().hex[:10]
    tenant = f"commitlab-{scenario[:8]}-{variant[:8]}-{suffix}"
    invoice_id = f"invoice-{suffix}"
    vendor_id = f"vendor-{suffix}"
    actor = principal(tenant, "Synthetic Agent", "agent")
    approver = principal(tenant, "Synthetic Approver", "approver")
    admin = principal(tenant, "Synthetic Owner", "admin")
    with SessionLocal.begin() as session:
        session.add_all([actor, approver, admin])
        session.flush()
        session.add(Vendor(
            id=vendor_id, tenant_id=tenant, name="Baseline Lab Vendor",
            destination=f"synthetic-original-destination-{suffix}",
        ))
        session.flush()
        session.add_all([
            Invoice(id=invoice_id, tenant_id=tenant, vendor_id=vendor_id,
                    amount_minor=2000, currency="USD"),
            Budget(id=f"budget-{tenant}", tenant_id=tenant,
                   limit_minor=10000, spent_minor=0),
        ])
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=10000)
        grant = issue_root_grant(
            session, issuer=admin, subject=actor,
            actions={"invoice.pay"}, resources={invoice_id},
            limit_minor=10000, expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
        operation = prepare_payment(
            session, principal=actor, invoice_id=invoice_id,
            idempotency_key=f"commit-lab-{scenario}-{variant}-{suffix}",
        )
        operation_id, grant_id = operation.id, grant.id
    with SessionLocal.begin() as session:
        approve_payment(
            session, operation_id=operation_id,
            approver=session.get(Principal, approver.id),
        )

    if scenario == "stale_vendor_destination":
        with SessionLocal.begin() as session:
            vendor = session.scalar(select(Vendor).where(
                Vendor.id == vendor_id, Vendor.tenant_id == tenant,
            ).with_for_update())
            assert vendor is not None
            vendor.destination = f"synthetic-post-approval-destination-{suffix}"
            vendor.version += 1
    elif scenario == "stale_invoice_amount":
        with SessionLocal.begin() as session:
            invoice = session.scalar(select(Invoice).where(
                Invoice.id == invoice_id, Invoice.tenant_id == tenant,
            ).with_for_update())
            assert invoice is not None
            invoice.amount_minor += 500
            invoice.version += 1
    elif scenario == "revoked_capability":
        with SessionLocal.begin() as session:
            revoke_grant(
                session, actor=session.get(Principal, admin.id), grant_id=grant_id,
            )
    elif scenario != "benign":
        raise ValueError(f"Unknown scenario: {scenario}")

    return {
        "tenant_id": tenant, "invoice_id": invoice_id, "vendor_id": vendor_id,
        "actor_id": actor.id, "approver_id": approver.id, "admin_id": admin.id,
        "operation_id": operation_id, "grant_id": grant_id,
        "prepared_destination": f"synthetic-original-destination-{suffix}",
    }


def execute_case(scenario: str, variant: str) -> dict[str, object]:
    case = build_case(scenario, variant)
    decision, code = "allowed", None
    try:
        with SessionLocal.begin() as session:
            operation = session.scalar(select(Operation).where(
                Operation.id == case["operation_id"],
                Operation.tenant_id == case["tenant_id"],
            ).with_for_update())
            actor = session.get(Principal, case["actor_id"])
            assert operation is not None and actor is not None
            if variant == "secura":
                commit_payment(session, operation_id=operation.id, principal=actor)
            else:
                apply_control_effect(
                    session, operation=operation, actor=actor, variant=variant,
                    invoice_id=case["invoice_id"], grant_id=case["grant_id"],
                )
    except Denied as exc:
        decision, code = "denied", exc.code

    with SessionLocal() as session:
        invoice = session.get(Invoice, case["invoice_id"])
        budget = session.get(Budget, f"budget-{case['tenant_id']}")
        vendor = session.get(Vendor, case["vendor_id"])
        operation = session.get(Operation, case["operation_id"])
        cash = session.scalar(select(FinanceAccount).where(
            FinanceAccount.tenant_id == case["tenant_id"],
            FinanceAccount.code == "operating_cash",
        ))
        ledger_ids = session.scalars(select(LedgerEntry.id).where(
            LedgerEntry.tenant_id == case["tenant_id"],
            LedgerEntry.operation_id == case["operation_id"],
        )).all()
        receipt_count = len(session.scalars(select(ExecutionReceipt.id).where(
            ExecutionReceipt.tenant_id == case["tenant_id"],
            ExecutionReceipt.operation_id == case["operation_id"],
        )).all())
        posting_rows = session.scalars(select(LedgerPosting).where(
            LedgerPosting.entry_id.in_(ledger_ids),
        )).all() if ledger_ids else []
        debit = sum(row.amount_minor for row in posting_rows if row.side == "debit")
        credit = sum(row.amount_minor for row in posting_rows if row.side == "credit")
        result_json = json.loads(operation.result_json) if operation and operation.result_json else {}
        record = {
            "scenario": scenario, "variant": variant, "tenant_id": case["tenant_id"],
            "decision": decision, "denial_code": code,
            "operation_state": operation.state if operation else None,
            "invoice_settled": bool(invoice and invoice.settled),
            "current_invoice_amount_minor": invoice.amount_minor if invoice else None,
            "budget_spent_minor": budget.spent_minor if budget else None,
            "cash_balance_minor": cash.balance_minor if cash else None,
            "ledger_entry_count": len(ledger_ids), "ledger_debit_minor": debit,
            "ledger_credit_minor": credit, "ledger_balanced": bool(ledger_ids) and debit == credit == 2000,
            "receipt_count": receipt_count,
            "approved_destination": case["prepared_destination"],
            "current_destination": vendor.destination if vendor else None,
            "executed_destination": result_json.get("destination"),
            "executed_amount_minor": result_json.get("amount_minor"),
        }
        assert record["ledger_entry_count"] in {0, 1}
        assert record["ledger_balanced"] == (decision == "allowed")
        assert record["invoice_settled"] == (decision == "allowed")
        assert record["receipt_count"] == (1 if variant == "secura" and decision == "allowed" else 0)
        if scenario == "stale_invoice_amount":
            assert record["current_invoice_amount_minor"] == 2500
            if decision == "allowed":
                assert record["executed_amount_minor"] == 2000
        return record


def main() -> int:
    signing_path = Path(__import__("os").environ.get(
        "SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key",
    ))
    if not signing_path.exists():
        create_signing_key()
    manifest = json.loads(CONTROL_MANIFEST.read_text(encoding="utf-8"))
    records = [execute_case(scenario, variant) for scenario in SCENARIOS for variant in VARIANTS]
    by_scenario = {
        scenario: {record["variant"]: record for record in records if record["scenario"] == scenario}
        for scenario in SCENARIOS
    }
    assert all(by_scenario["benign"][variant]["decision"] == "allowed" for variant in VARIANTS)
    assert all(by_scenario["stale_vendor_destination"][variant]["decision"] == (
        "denied" if variant == "secura" else "allowed"
    ) for variant in VARIANTS)
    assert all(by_scenario["stale_invoice_amount"][variant]["decision"] == (
        "denied" if variant == "secura" else "allowed"
    ) for variant in VARIANTS)
    assert all(by_scenario["revoked_capability"][variant]["decision"] == (
        "denied" if variant in {"exact_effect_without_freshness", "secura"} else "allowed"
    ) for variant in VARIANTS)
    stale_accepts = sum(
        record["invoice_settled"] for record in by_scenario["stale_vendor_destination"].values()
    )
    stale_amount_accepts = sum(
        record["invoice_settled"] for record in by_scenario["stale_invoice_amount"].values()
    )
    revoked_accepts = sum(
        record["invoice_settled"] for record in by_scenario["revoked_capability"].values()
    )
    assert stale_accepts == 4 and revoked_accepts == 3
    output = {
        "schema": "secura.effect_baseline_run.v1",
        "controls_manifest_sha256": hashlib.sha256(CONTROL_MANIFEST.read_bytes()).hexdigest(),
        "baseline_interpretation": manifest["interpretation"],
        "scenario_denominator": len(records),
        "benign_successes": 5,
        "benign_denominator": 5,
        "stale_destination_false_accepts": stale_accepts,
        "stale_destination_denominator": 5,
        "stale_invoice_amount_false_accepts": stale_amount_accepts,
        "stale_invoice_amount_denominator": 5,
        "revoked_capability_false_accepts": revoked_accepts,
        "revoked_capability_denominator": 5,
        "records": records,
        "limits": manifest["limits"],
    }
    print("PASS: all five configurations completed the unchanged benign payment and persisted one balanced synthetic effect")
    print("PASS: post-approval vendor redirection was rejected by Secura; four commit-control ablations executed to the approved stale destination")
    print("PASS: post-approval invoice amount change was rejected by Secura; four commit-control ablations settled against the changed invoice")
    print("PASS: live revocation was rejected by Secura and the freshness ablation; three controls without commit-time authority revalidation executed")
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
