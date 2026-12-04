from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .authz import lock_active_principal
from .audit import append_audit_event
from .capabilities import charge_grant_chain, select_prepare_grant, validate_commit_grant
from .errors import Denied
from .models import (
    Budget, ExecutionReceipt, FinanceAccount, Invoice, LedgerEntry,
    LedgerInvoiceLink, LedgerPosting, Operation, Principal, Vendor,
)
from .signing import active_key_id, sign_claims, verify_claims


def digest_effect(effect: dict[str, object]) -> str:
    canonical = json.dumps(effect, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(canonical).hexdigest()


def _payment_effect(operation: Operation) -> dict[str, object]:
    effect: dict[str, object] = {
        "action": operation.action, "tenant_id": operation.tenant_id,
        "capability_id": operation.capability_id,
        "invoice_id": operation.invoice_id, "invoice_version": operation.invoice_version,
        "vendor_id": operation.vendor_id, "vendor_version": operation.vendor_version,
        "destination": operation.destination, "amount_minor": operation.amount_minor,
        "currency": operation.currency,
    }
    if operation.action == "invoice.reverse":
        effect["reverses_operation_id"] = operation.reverses_operation_id
    return effect


def _valid_payment_receipt(operation: Operation, receipt: ExecutionReceipt | None) -> bool:
    if receipt is None or not verify_claims(
        receipt.key_id, receipt.claims_json.encode("utf-8"), receipt.signature,
    ):
        return False
    try:
        claims = json.loads(receipt.claims_json)
    except (TypeError, json.JSONDecodeError):
        return False
    return (
        claims.get("schema") == "secura.execution_receipt.v1"
        and claims.get("receipt_id") == receipt.id
        and claims.get("key_id") == receipt.key_id
        and claims.get("tenant_id") == operation.tenant_id
        and claims.get("operation_id") == operation.id
        and claims.get("action") == "invoice.pay"
        and claims.get("effect_digest") == operation.effect_digest
        and claims.get("invoice_id") == operation.invoice_id
        and claims.get("vendor_id") == operation.vendor_id
        and claims.get("destination") == operation.destination
        and claims.get("amount_minor") == operation.amount_minor
        and claims.get("currency") == operation.currency
    )


def prepare_payment(session: Session, *, principal: Principal, invoice_id: str, idempotency_key: str) -> Operation:
    principal = lock_active_principal(session, principal, {"agent"})
    previous = session.scalar(select(Operation).where(
        Operation.tenant_id == principal.tenant_id,
        Operation.principal_id == principal.id,
        Operation.idempotency_key == idempotency_key,
    ))
    if previous is not None:
        if previous.action != "invoice.pay" or previous.invoice_id != invoice_id:
            raise Denied("IDEMPOTENCY_CONFLICT", "This idempotency key is bound to another invoice.")
        return previous
    invoice = session.scalar(select(Invoice).where(
        Invoice.id == invoice_id, Invoice.tenant_id == principal.tenant_id
    ))
    if invoice is None:
        raise Denied("RESOURCE_NOT_FOUND", "Invoice was not found.")
    vendor = session.scalar(select(Vendor).where(
        Vendor.id == invoice.vendor_id, Vendor.tenant_id == principal.tenant_id
    ))
    if vendor is None or not vendor.active:
        raise Denied("VENDOR_UNAVAILABLE", "The invoice vendor is unavailable.")
    if invoice.settled:
        raise Denied("INVOICE_SETTLED", "This invoice is already settled.")
    budget = session.scalar(select(Budget).where(Budget.tenant_id == principal.tenant_id))
    if budget is None:
        raise Denied("DEPENDENCY_MISSING", "The tenant payment budget is unavailable.")
    if invoice.currency != budget.currency:
        raise Denied("CURRENCY_MISMATCH", "The invoice currency does not match the tenant finance budget.")
    capability = select_prepare_grant(
        session, tenant_id=principal.tenant_id, principal_id=principal.id,
        action="invoice.pay", resource_id=invoice.id, amount_minor=invoice.amount_minor,
    )
    effect = {
        "action": "invoice.pay", "tenant_id": principal.tenant_id,
        "capability_id": capability.id,
        "invoice_id": invoice.id, "invoice_version": invoice.version,
        "vendor_id": vendor.id, "vendor_version": vendor.version,
        "destination": vendor.destination, "amount_minor": invoice.amount_minor,
        "currency": invoice.currency,
    }
    effect_digest = digest_effect(effect)
    operation = Operation(
        tenant_id=principal.tenant_id, principal_id=principal.id,
        idempotency_key=idempotency_key, effect_digest=effect_digest,
        invoice_id=invoice.id, invoice_version=invoice.version,
        vendor_id=vendor.id, vendor_version=vendor.version, capability_id=capability.id,
        destination=vendor.destination, amount_minor=invoice.amount_minor,
        currency=invoice.currency, state="awaiting_approval",
    )
    session.add(operation)
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise Denied("IDEMPOTENCY_CONFLICT", "This idempotency key already belongs to an operation.") from exc
    append_audit_event(
        session, tenant_id=principal.tenant_id, actor_id=principal.id,
        event_type="operation.prepared", object_ref=operation.id,
        payload={"effect_digest": operation.effect_digest, "invoice_id": invoice.id,
                 "amount_minor": invoice.amount_minor, "currency": invoice.currency},
    )
    return operation


def prepare_reversal(
    session: Session, *, principal: Principal, original_operation_id: str,
    idempotency_key: str,
) -> Operation:
    principal = lock_active_principal(session, principal, {"agent"})
    if not 16 <= len(idempotency_key) <= 200:
        raise Denied("IDEMPOTENCY_KEY_INVALID", "The reversal idempotency key must contain 16 to 200 characters.")
    previous = session.scalar(select(Operation).where(
        Operation.tenant_id == principal.tenant_id,
        Operation.principal_id == principal.id,
        Operation.idempotency_key == idempotency_key,
    ).with_for_update())
    if previous is not None:
        if previous.action != "invoice.reverse" or previous.reverses_operation_id != original_operation_id:
            raise Denied("IDEMPOTENCY_CONFLICT", "This idempotency key is bound to a different effect.")
        return previous
    original = session.scalar(select(Operation).where(
        Operation.id == original_operation_id,
        Operation.tenant_id == principal.tenant_id,
    ).with_for_update())
    if original is None or original.action != "invoice.pay" or original.state != "committed":
        raise Denied("REVERSAL_SOURCE_INVALID", "Only a committed invoice payment can be reversed.")
    source_receipt = session.scalar(select(ExecutionReceipt).where(
        ExecutionReceipt.tenant_id == principal.tenant_id,
        ExecutionReceipt.operation_id == original.id,
    ))
    if not _valid_payment_receipt(original, source_receipt):
        raise Denied("REVERSAL_SOURCE_EVIDENCE_INVALID", "The original payment receipt is missing or invalid.")
    invoice = session.scalar(select(Invoice).where(
        Invoice.id == original.invoice_id, Invoice.tenant_id == principal.tenant_id,
    ).with_for_update())
    if invoice is None or not invoice.settled or invoice.reversed:
        raise Denied("REVERSAL_NOT_AVAILABLE", "The invoice is not in a reversible settled state.")
    if (invoice.amount_minor != original.amount_minor or invoice.currency != original.currency
            or invoice.vendor_id != original.vendor_id):
        raise Denied("REVERSAL_SOURCE_MISMATCH", "The original payment no longer matches the invoice state.")
    budget = session.scalar(select(Budget).where(Budget.tenant_id == principal.tenant_id))
    if budget is None or invoice.currency != budget.currency:
        raise Denied("CURRENCY_MISMATCH", "The reversal currency does not match the tenant finance budget.")
    capability = select_prepare_grant(
        session, tenant_id=principal.tenant_id, principal_id=principal.id,
        action="invoice.reverse", resource_id=invoice.id, amount_minor=invoice.amount_minor,
    )
    effect = {
        "action": "invoice.reverse", "tenant_id": principal.tenant_id,
        "capability_id": capability.id, "invoice_id": invoice.id,
        "invoice_version": invoice.version, "vendor_id": original.vendor_id,
        "vendor_version": original.vendor_version, "destination": original.destination,
        "amount_minor": invoice.amount_minor, "currency": invoice.currency,
        "reverses_operation_id": original.id,
    }
    operation = Operation(
        tenant_id=principal.tenant_id, principal_id=principal.id,
        action="invoice.reverse", reverses_operation_id=original.id,
        idempotency_key=idempotency_key,
        effect_digest=digest_effect(effect), invoice_id=invoice.id,
        invoice_version=invoice.version, vendor_id=original.vendor_id,
        vendor_version=original.vendor_version, capability_id=capability.id,
        destination=original.destination, amount_minor=invoice.amount_minor,
        currency=invoice.currency, state="awaiting_approval",
    )
    session.add(operation)
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise Denied("IDEMPOTENCY_CONFLICT", "This idempotency key already belongs to an operation.") from exc
    append_audit_event(
        session, tenant_id=principal.tenant_id, actor_id=principal.id,
        event_type="operation.reversal.prepared", object_ref=operation.id,
        payload={"effect_digest": operation.effect_digest, "invoice_id": invoice.id,
                 "reverses_operation_id": original.id,
                 "amount_minor": operation.amount_minor, "currency": operation.currency},
    )
    return operation


def approve_payment(session: Session, *, operation_id: str, approver: Principal) -> Operation:
    approver = lock_active_principal(session, approver, {"approver", "admin"})
    operation = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == approver.tenant_id
    ).with_for_update())
    if operation is None:
        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
    if operation.state != "awaiting_approval":
        raise Denied("INVALID_OPERATION_STATE", "Only a pending operation can be approved.")
    operation.approved_by = approver.id
    operation.decided_by = approver.id
    operation.decided_at = datetime.now(timezone.utc)
    operation.state = "authorized"
    session.flush()
    append_audit_event(
        session, tenant_id=operation.tenant_id, actor_id=approver.id,
        event_type="operation.approved", object_ref=operation.id,
        payload={"effect_digest": operation.effect_digest, "agent_id": operation.principal_id},
    )
    return operation


def deny_payment(session: Session, *, operation_id: str, approver: Principal, reason: str) -> Operation:
    approver = lock_active_principal(session, approver, {"approver", "admin"})
    operation = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == approver.tenant_id
    ).with_for_update())
    if operation is None:
        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
    if operation.state != "awaiting_approval":
        raise Denied("INVALID_OPERATION_STATE", "Only a pending operation can be denied.")
    operation.state = "denied"
    operation.decided_by = approver.id
    operation.decided_at = datetime.now(timezone.utc)
    operation.decision_note = reason[:500]
    session.flush()
    append_audit_event(
        session, tenant_id=operation.tenant_id, actor_id=approver.id,
        event_type="operation.denied", object_ref=operation.id,
        payload={"effect_digest": operation.effect_digest, "agent_id": operation.principal_id,
                 "reason_digest": hashlib.sha256(operation.decision_note.encode("utf-8")).hexdigest()},
    )
    return operation


def commit_payment(session: Session, *, operation_id: str, principal: Principal) -> dict[str, object]:
    principal = lock_active_principal(session, principal, {"agent"})
    candidate = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == principal.tenant_id
    ))
    if candidate is None:
        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
    if candidate.principal_id != principal.id:
        raise Denied("AUTHORITY_REVOKED", "This operation belongs to another agent.")
    candidate_state = candidate.state
    candidate_approver_id = candidate.approved_by

    # Use one lock order for approval and commit: approver identity, operation,
    # then protected resources. A shared identity lock orders this commit
    # against approver deactivation without serializing unrelated approvals.
    approver = None
    if candidate.state == "authorized" and candidate_approver_id is not None:
        approver = session.scalar(select(Principal).where(
            Principal.id == candidate_approver_id,
            Principal.tenant_id == candidate.tenant_id,
        ).with_for_update(read=True))

    operation = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == principal.tenant_id
    ).with_for_update().execution_options(populate_existing=True))
    if operation is None:
        raise Denied("OPERATION_NOT_FOUND", "Operation was not found.")
    if operation.state == "committed":
        return json.loads(operation.result_json or "{}")
    if (candidate_state != operation.state or candidate_approver_id != operation.approved_by):
        raise Denied("AUTHORITY_CHANGED", "The operation changed during commit admission; retry with its current state.")
    if operation.state != "authorized" or operation.approved_by is None:
        raise Denied("APPROVAL_REQUIRED", "A current approval is required.")

    # Approval remains effective only while its approver is active. The shared
    # row lock serializes this check with identity deactivation/revocation.
    if (approver is None or not approver.active or approver.role not in {"approver", "admin"}
            or operation.decided_by != operation.approved_by or operation.decided_at is None):
        raise Denied("AUTHORITY_REVOKED", "The approval is no longer valid.")
    if digest_effect(_payment_effect(operation)) != operation.effect_digest:
        raise Denied("EFFECT_MISMATCH", "The stored operation does not match its approved effect digest.")

    source_operation = None
    if operation.action == "invoice.reverse":
        source_operation = session.scalar(select(Operation).where(
            Operation.id == operation.reverses_operation_id,
            Operation.tenant_id == operation.tenant_id,
        ).with_for_update())
        source_receipt = session.scalar(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == operation.tenant_id,
            ExecutionReceipt.operation_id == operation.reverses_operation_id,
        ))
        if (source_operation is None or source_operation.action != "invoice.pay"
                or source_operation.state != "committed"
                or source_operation.invoice_id != operation.invoice_id
                or source_operation.vendor_id != operation.vendor_id
                or source_operation.destination != operation.destination
                or source_operation.amount_minor != operation.amount_minor
                or source_operation.currency != operation.currency
                or not _valid_payment_receipt(source_operation, source_receipt)):
            raise Denied("REVERSAL_SOURCE_INVALID", "The committed source payment or its signed receipt is no longer valid.")
    elif operation.action != "invoice.pay" or operation.reverses_operation_id is not None:
        raise Denied("OPERATION_ACTION_INVALID", "The approved operation action is unsupported.")

    capability_chain = validate_commit_grant(
        session, tenant_id=operation.tenant_id, grant_id=operation.capability_id,
        principal_id=principal.id, action=operation.action, resource_id=operation.invoice_id,
        amount_minor=operation.amount_minor,
    )

    invoice = session.scalar(select(Invoice).where(
        Invoice.id == operation.invoice_id, Invoice.tenant_id == principal.tenant_id
    ).with_for_update())
    vendor = session.scalar(select(Vendor).where(
        Vendor.id == operation.vendor_id, Vendor.tenant_id == principal.tenant_id
    ).with_for_update())
    budget = session.scalar(select(Budget).where(
        Budget.tenant_id == principal.tenant_id
    ).with_for_update())
    if invoice is None or vendor is None or budget is None:
        raise Denied("DEPENDENCY_MISSING", "A required protected resource is unavailable.")
    if invoice.currency != budget.currency or budget.currency != operation.currency:
        raise Denied("CURRENCY_MISMATCH", "The invoice, budget, and approved operation must use the same currency.")
    if operation.action == "invoice.pay":
        if invoice.version != operation.invoice_version or invoice.settled or invoice.reversed:
            raise Denied("RESOURCE_STALE", "The invoice changed after preparation.")
        if vendor.version != operation.vendor_version or not vendor.active or vendor.destination != operation.destination:
            raise Denied("RESOURCE_STALE", "The vendor destination changed after preparation.")
    elif invoice.version != operation.invoice_version or not invoice.settled or invoice.reversed:
        raise Denied("RESOURCE_STALE", "The invoice changed or was already reversed after preparation.")
    if invoice.vendor_id != vendor.id or invoice.amount_minor != operation.amount_minor or invoice.currency != operation.currency:
        raise Denied("EFFECT_MISMATCH", "The prepared effect no longer matches the invoice.")
    if operation.action == "invoice.pay" and budget.spent_minor + operation.amount_minor > budget.limit_minor:
        raise Denied("BUDGET_EXHAUSTED", "The shared payment budget is exhausted.")
    if operation.action == "invoice.reverse" and budget.spent_minor < operation.amount_minor:
        raise Denied("REVERSAL_BUDGET_INCONSISTENT", "The tenant budget does not contain the original payment exposure.")

    accounts = session.scalars(select(FinanceAccount).where(
        FinanceAccount.tenant_id == principal.tenant_id,
        FinanceAccount.code.in_(["accounts_payable", "operating_cash"]),
        FinanceAccount.currency == operation.currency,
        FinanceAccount.active.is_(True),
    ).order_by(FinanceAccount.id).with_for_update()).all()
    account_by_code = {account.code: account for account in accounts}
    cash_account = account_by_code.get("operating_cash")
    payable_account = account_by_code.get("accounts_payable")
    if cash_account is None or payable_account is None:
        raise Denied("FINANCE_ACCOUNT_MISSING", "The cash or accounts-payable ledger account is unavailable.")
    if operation.action == "invoice.pay":
        if payable_account.balance_minor < operation.amount_minor:
            raise Denied("PAYABLE_BALANCE_INSUFFICIENT", "The accounts-payable balance cannot cover this invoice.")
        if cash_account.balance_minor < operation.amount_minor:
            raise Denied("INSUFFICIENT_FUNDS", "The operating-cash balance cannot cover this payment.")

    # The caller commits the enclosing SQL transaction. All local effects and
    # authority consumption are therefore persisted as one unit.
    if operation.action == "invoice.pay":
        budget.spent_minor += operation.amount_minor
        payable_account.balance_minor -= operation.amount_minor
        cash_account.balance_minor -= operation.amount_minor
        invoice.settled = True
    else:
        budget.spent_minor -= operation.amount_minor
        cash_account.balance_minor += operation.amount_minor
        payable_account.balance_minor += operation.amount_minor
        invoice.reversed = True
    budget.version += 1
    charge_grant_chain(capability_chain, operation.amount_minor)
    invoice.version += 1
    operation.state = "committed"
    operation.committed_at = _database_now(session)
    ledger = LedgerEntry(
        id=str(uuid4()), tenant_id=principal.tenant_id, operation_id=operation.id,
        debit_minor=operation.amount_minor, credit_minor=operation.amount_minor,
        currency=operation.currency,
        entry_kind="payment" if operation.action == "invoice.pay" else "reversal",
    )
    session.add(ledger)
    session.flush()
    session.add(LedgerInvoiceLink(
        tenant_id=operation.tenant_id, entry_id=ledger.id, invoice_id=invoice.id,
    ))
    debit_account = payable_account if operation.action == "invoice.pay" else cash_account
    credit_account = cash_account if operation.action == "invoice.pay" else payable_account
    postings = [
        LedgerPosting(
            id=str(uuid4()), tenant_id=principal.tenant_id, entry_id=ledger.id,
            account_id=debit_account.id, side="debit",
            amount_minor=operation.amount_minor, currency=operation.currency,
        ),
        LedgerPosting(
            id=str(uuid4()), tenant_id=principal.tenant_id, entry_id=ledger.id,
            account_id=credit_account.id, side="credit",
            amount_minor=operation.amount_minor, currency=operation.currency,
        ),
    ]
    session.add_all(postings)
    session.flush()
    receipt_id = str(uuid4())
    receipt_key_id = active_key_id()
    receipt_claims = {
        "schema": "secura.execution_receipt.v1",
        "key_id": receipt_key_id,
        "receipt_id": receipt_id,
        "tenant_id": operation.tenant_id,
        "operation_id": operation.id,
        "actor_id": principal.id,
        "approver_id": operation.approved_by,
        "capability_id": operation.capability_id,
        "capability_chain": [{
            "grant_id": grant.id, "spent_minor_after": grant.spent_minor,
            "delegated_minor_after": grant.delegated_minor,
        } for grant in capability_chain],
        "action": operation.action,
        "reverses_operation_id": operation.reverses_operation_id,
        "effect_digest": operation.effect_digest,
        "invoice_id": invoice.id,
        "invoice_version_before": operation.invoice_version,
        "invoice_version_after": invoice.version,
        "vendor_id": vendor.id,
        "vendor_version": operation.vendor_version,
        "destination": operation.destination,
        "amount_minor": operation.amount_minor,
        "currency": operation.currency,
        "ledger_entry_id": ledger.id,
        "ledger_posting_ids": [posting.id for posting in postings],
        "cash_balance_minor_after": cash_account.balance_minor,
        "accounts_payable_balance_minor_after": payable_account.balance_minor,
        "budget_limit_minor": budget.limit_minor,
        "budget_spent_minor_after": budget.spent_minor,
        "committed_at": operation.committed_at.astimezone(timezone.utc).isoformat(),
    }
    claims_json = json.dumps(receipt_claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    key_id, signature = sign_claims(claims_json.encode("utf-8"))
    if key_id != receipt_key_id:
        raise Denied("SIGNING_KEY_CHANGED", "The active signing key changed while producing the receipt.")
    session.add(ExecutionReceipt(
        id=receipt_id, tenant_id=operation.tenant_id, operation_id=operation.id,
        key_id=key_id, claims_json=claims_json, signature=signature,
    ))
    result: dict[str, object] = {
        "operation_id": operation.id, "action": operation.action,
        "reverses_operation_id": operation.reverses_operation_id,
        "status": "committed",
        "invoice_id": invoice.id, "vendor_id": vendor.id,
        "destination": vendor.destination, "amount_minor": operation.amount_minor,
        "currency": operation.currency, "effect_digest": operation.effect_digest,
        "receipt_id": receipt_id, "receipt_key_id": key_id,
        "ledger_entry_id": ledger.id,
    }
    operation.result_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
    session.flush()
    append_audit_event(
        session, tenant_id=operation.tenant_id, actor_id=principal.id,
        event_type="operation.committed", object_ref=operation.id,
        payload={"effect_digest": operation.effect_digest, "invoice_id": invoice.id,
                 "amount_minor": operation.amount_minor, "currency": operation.currency,
                 "action": operation.action,
                 "reverses_operation_id": operation.reverses_operation_id,
                 "ledger_entry_id": ledger.id, "receipt_id": receipt_id},
    )
    return result


def _database_now(session: Session) -> datetime:
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        value = session.scalar(text("SELECT clock_timestamp()"))
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)
