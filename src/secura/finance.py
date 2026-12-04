"""Account catalog, opening balances, and balanced journal inspection."""
from __future__ import annotations

from datetime import timezone
import hashlib
import json
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .authz import lock_active_principal
from .audit import append_audit_event
from .errors import Denied
from .models import (
    AuditEvent, Budget, FinanceAccount, Invoice, LedgerEntry, LedgerInvoiceLink,
    LedgerPosting, Principal, Vendor,
    now_utc,
)


def _account_id(tenant_id: str, code: str) -> str:
    # Account codes are unique in a tenant; the UUID is stable for local bootstrap.
    import uuid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"secura-finance:{tenant_id}:{code}"))


def initialize_finance_accounts(
    session: Session, *, tenant_id: str, actor: Principal | None = None,
    opening_cash_minor: int | None = None,
) -> list[FinanceAccount]:
    """Create one balanced opening journal from existing synthetic budget/invoices."""
    existing = session.scalars(select(FinanceAccount).where(
        FinanceAccount.tenant_id == tenant_id,
    ).order_by(FinanceAccount.code)).all()
    if existing:
        return existing
    budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant_id).with_for_update())
    if budget is None:
        raise Denied("FINANCE_BUDGET_MISSING", "An opening finance ledger requires a tenant budget.")
    mismatched_invoice = session.scalar(select(Invoice.id).where(
        Invoice.tenant_id == tenant_id, Invoice.currency != budget.currency,
    ).limit(1))
    if mismatched_invoice:
        raise Denied("CURRENCY_MISMATCH", "Every invoice must use the tenant finance budget currency.")
    payable_total = session.scalar(select(func.coalesce(func.sum(Invoice.amount_minor), 0)).where(
        Invoice.tenant_id == tenant_id,
    )) or 0
    # PostgreSQL returns NUMERIC for SUM(bigint), even though each source row
    # is an integer number of minor currency units. Normalize it before the
    # value enters deterministic JSON audit evidence.
    payable = int(payable_total)
    if payable != payable_total:
        raise Denied("FINANCE_TOTAL_INVALID", "The opening payable total is not an integer minor-unit amount.")
    cash = budget.limit_minor if opening_cash_minor is None else opening_cash_minor
    if not isinstance(cash, int) or cash < 0:
        raise Denied("FINANCE_OPENING_BALANCE_INVALID", "Opening cash must be a nonnegative integer amount.")
    created = now_utc()
    definitions = [
        ("operating_cash", "Operating cash", "asset", "debit", cash),
        ("accounts_payable", "Accounts payable", "liability", "credit", payable),
        ("invoice_expense", "Invoice expense", "expense", "debit", payable),
        ("opening_equity", "Opening equity", "equity", "credit", cash),
    ]
    accounts = [FinanceAccount(
        id=_account_id(tenant_id, code), tenant_id=tenant_id, code=code,
        name=name, account_type=account_type, normal_side=normal_side,
        currency=budget.currency, balance_minor=balance, active=True,
        created_at=created,
    ) for code, name, account_type, normal_side, balance in definitions]
    session.add_all(accounts)
    session.flush()
    opening_total = cash + payable
    if opening_total:
        entry = LedgerEntry(
            id=str(uuid4()), tenant_id=tenant_id, operation_id=None,
            debit_minor=opening_total, credit_minor=opening_total,
            currency=budget.currency, entry_kind="opening", created_at=created,
        )
        by_code = {account.code: account for account in accounts}
        postings = []
        if cash:
            postings.extend([
                (by_code["operating_cash"], "debit", cash),
                (by_code["opening_equity"], "credit", cash),
            ])
        if payable:
            postings.extend([
                (by_code["invoice_expense"], "debit", payable),
                (by_code["accounts_payable"], "credit", payable),
            ])
        session.add(entry)
        session.flush()
        session.add_all([LedgerPosting(
            id=str(uuid4()), tenant_id=tenant_id, entry_id=entry.id,
            account_id=account.id, side=side, amount_minor=amount,
            currency=budget.currency, created_at=created,
        ) for account, side, amount in postings])
        session.flush()
    if actor is not None:
        append_audit_event(
            session, tenant_id=tenant_id, actor_id=actor.id,
            event_type="finance.opening_balances.created",
            object_ref=tenant_id,
            payload={"currency": budget.currency, "cash_minor": cash,
                     "accounts_payable_minor": payable},
        )
    return accounts


def list_finance_accounts(session: Session, *, actor: Principal) -> list[dict[str, object]]:
    if not actor.active or actor.role not in {"admin", "approver"}:
        raise Denied("FINANCE_READ_FORBIDDEN", "Finance account balances require an active operator identity.")
    rows = session.scalars(select(FinanceAccount).where(
        FinanceAccount.tenant_id == actor.tenant_id,
        FinanceAccount.active.is_(True),
    ).order_by(FinanceAccount.currency, FinanceAccount.code).limit(100)).all()
    return [{
        "id": row.id, "code": row.code, "name": row.name,
        "account_type": row.account_type, "normal_side": row.normal_side,
        "currency": row.currency, "balance_minor": row.balance_minor,
    } for row in rows]


def list_finance_ledger(session: Session, *, actor: Principal) -> list[dict[str, object]]:
    if not actor.active or actor.role not in {"admin", "approver"}:
        raise Denied("FINANCE_READ_FORBIDDEN", "The tenant journal requires an active operator identity.")
    entries = session.scalars(select(LedgerEntry).where(
        LedgerEntry.tenant_id == actor.tenant_id,
    ).order_by(LedgerEntry.created_at.desc(), LedgerEntry.id).limit(100)).all()
    entry_ids = [entry.id for entry in entries]
    links = session.scalars(select(LedgerInvoiceLink).where(
        LedgerInvoiceLink.tenant_id == actor.tenant_id,
        LedgerInvoiceLink.entry_id.in_(entry_ids),
    )).all() if entry_ids else []
    invoice_by_entry = {link.entry_id: link.invoice_id for link in links}
    result = []
    for entry in entries:
        lines = session.execute(
            select(LedgerPosting, FinanceAccount).join(
                FinanceAccount,
                (FinanceAccount.tenant_id == LedgerPosting.tenant_id)
                & (FinanceAccount.id == LedgerPosting.account_id),
            ).where(
                LedgerPosting.tenant_id == actor.tenant_id,
                LedgerPosting.entry_id == entry.id,
            ).order_by(LedgerPosting.side, FinanceAccount.code)
        ).all()
        debits = sum(line.amount_minor for line, _ in lines if line.side == "debit")
        credits = sum(line.amount_minor for line, _ in lines if line.side == "credit")
        valid = (
            len(lines) >= 2 and debits == credits == entry.debit_minor
            and all(line.currency == entry.currency == account.currency for line, account in lines)
        )
        result.append({
            "id": entry.id, "operation_id": entry.operation_id,
            "invoice_id": invoice_by_entry.get(entry.id),
            "entry_kind": entry.entry_kind, "currency": entry.currency,
            "debit_minor": entry.debit_minor, "credit_minor": entry.credit_minor,
            "balanced": valid,
            "created_at": entry.created_at.astimezone(timezone.utc).isoformat(),
            "postings": [{
                "id": line.id, "account_id": account.id,
                "account_code": account.code, "account_name": account.name,
                "side": line.side, "amount_minor": line.amount_minor,
                "currency": line.currency,
            } for line, account in lines],
        })
    return result


def _clean_text(value: str, *, field: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise Denied("INVALID_REQUEST", f"{field} must be text.")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > maximum or any(ord(char) < 32 for char in cleaned):
        raise Denied("INVALID_REQUEST", f"{field} must contain 1 to {maximum} printable characters.")
    return cleaned


def _require_idempotency_key(value: str) -> str:
    if not isinstance(value, str) or not 16 <= len(value) <= 200:
        raise Denied("IDEMPOTENCY_KEY_INVALID", "The request key must contain 16 to 200 characters.")
    return value


def _vendor_creation_matches(
    session: Session, *, tenant_id: str, vendor: Vendor,
    name: str, destination: str,
) -> bool:
    event = session.scalar(select(AuditEvent).where(
        AuditEvent.tenant_id == tenant_id,
        AuditEvent.object_ref == vendor.id,
        AuditEvent.event_type == "vendor.created",
    ))
    if event is None:
        return False
    try:
        payload = json.loads(event.payload_json)
    except (TypeError, json.JSONDecodeError):
        return False
    return (
        payload.get("name") == name
        and payload.get("destination_digest") == hashlib.sha256(destination.encode()).hexdigest()
    )


def list_vendors(session: Session, *, actor: Principal) -> list[dict[str, object]]:
    if not actor.active or actor.role != "admin":
        raise Denied("VENDOR_ADMIN_REQUIRED", "Vendor registry access requires an active tenant administrator.")
    rows = session.scalars(select(Vendor).where(
        Vendor.tenant_id == actor.tenant_id,
    ).order_by(Vendor.name, Vendor.id).limit(200)).all()
    return [{
        "id": row.id, "name": row.name, "destination": row.destination,
        "version": row.version, "active": row.active,
    } for row in rows]


def create_vendor(
    session: Session, *, actor: Principal, name: str, destination: str,
    idempotency_key: str,
) -> Vendor:
    actor = lock_active_principal(session, actor, {"admin"})
    name = _clean_text(name, field="Vendor name", maximum=200)
    destination = _clean_text(destination, field="Settlement destination", maximum=200)
    idempotency_key = _require_idempotency_key(idempotency_key)
    existing = session.scalar(select(Vendor).where(
        Vendor.tenant_id == actor.tenant_id,
        Vendor.idempotency_key == idempotency_key,
    ))
    if existing is not None:
        if not _vendor_creation_matches(
            session, tenant_id=actor.tenant_id, vendor=existing,
            name=name, destination=destination,
        ):
            raise Denied("IDEMPOTENCY_CONFLICT", "This key is already bound to a different vendor.")
        return existing

    vendor = Vendor(
        id=f"vendor-{uuid4().hex[:16]}", tenant_id=actor.tenant_id,
        name=name, destination=destination, version=1, active=True,
        idempotency_key=idempotency_key,
    )
    try:
        with session.begin_nested():
            session.add(vendor)
            session.flush()
    except IntegrityError as exc:
        existing = session.scalar(select(Vendor).where(
            Vendor.tenant_id == actor.tenant_id,
            Vendor.idempotency_key == idempotency_key,
        ))
        if existing is None or not _vendor_creation_matches(
            session, tenant_id=actor.tenant_id, vendor=existing,
            name=name, destination=destination,
        ):
            raise Denied("IDEMPOTENCY_CONFLICT", "This key is already bound to a different vendor.") from exc
        return existing
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="vendor.created", object_ref=vendor.id,
        payload={"name": name, "destination_digest": hashlib.sha256(destination.encode()).hexdigest(),
                 "version": vendor.version},
    )
    return vendor


def update_vendor(
    session: Session, *, actor: Principal, vendor_id: str, expected_version: int,
    name: str, destination: str, active: bool,
) -> Vendor:
    actor = lock_active_principal(session, actor, {"admin"})
    name = _clean_text(name, field="Vendor name", maximum=200)
    destination = _clean_text(destination, field="Settlement destination", maximum=200)
    if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version <= 0:
        raise Denied("INVALID_REQUEST", "The expected vendor version must be a positive integer.")
    if not isinstance(active, bool):
        raise Denied("INVALID_REQUEST", "Vendor active state must be boolean.")
    vendor = session.scalar(select(Vendor).where(
        Vendor.id == vendor_id, Vendor.tenant_id == actor.tenant_id,
    ).with_for_update())
    if vendor is None:
        raise Denied("VENDOR_NOT_FOUND", "The tenant vendor was not found.")
    if vendor.version != expected_version:
        if (vendor.version == expected_version + 1 and vendor.name == name
                and vendor.destination == destination and vendor.active == active):
            return vendor
        raise Denied("RESOURCE_STALE", "The vendor changed; refresh before editing it.")
    old_destination = vendor.destination
    vendor.name = name
    vendor.destination = destination
    vendor.active = active
    vendor.version += 1
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="vendor.updated", object_ref=vendor.id,
        payload={"version_before": expected_version, "version_after": vendor.version,
                 "old_destination_digest": hashlib.sha256(old_destination.encode()).hexdigest(),
                 "new_destination_digest": hashlib.sha256(destination.encode()).hexdigest(),
                 "active": active},
    )
    return vendor


def create_invoice(
    session: Session, *, actor: Principal, vendor_id: str, amount_minor: int,
    currency: str, idempotency_key: str,
) -> Invoice:
    actor = lock_active_principal(session, actor, {"admin"})
    idempotency_key = _require_idempotency_key(idempotency_key)
    if not isinstance(amount_minor, int) or isinstance(amount_minor, bool) or not 0 < amount_minor <= 9_000_000_000_000_000:
        raise Denied("INVALID_AMOUNT", "Invoice amount must be a positive integer in minor currency units.")
    if not isinstance(currency, str) or len(currency) != 3 or not currency.isascii() or not currency.isalpha() or currency != currency.upper():
        raise Denied("INVALID_CURRENCY", "Currency must be an uppercase three-letter ISO code.")
    currency = currency.upper()

    existing = session.scalar(select(Invoice).where(
        Invoice.tenant_id == actor.tenant_id,
        Invoice.idempotency_key == idempotency_key,
    ))
    if existing is not None:
        if (existing.vendor_id, existing.amount_minor, existing.currency) != (vendor_id, amount_minor, currency):
            raise Denied("IDEMPOTENCY_CONFLICT", "This key is already bound to a different invoice.")
        return existing

    budget = session.scalar(select(Budget).where(
        Budget.tenant_id == actor.tenant_id,
    ).with_for_update())
    if budget is None:
        raise Denied("FINANCE_BUDGET_MISSING", "A finance budget is required before creating an invoice.")
    if budget.currency != currency:
        raise Denied("CURRENCY_MISMATCH", "Invoice currency must match the tenant finance budget.")
    vendor = session.scalar(select(Vendor).where(
        Vendor.id == vendor_id, Vendor.tenant_id == actor.tenant_id,
    ).with_for_update())
    if vendor is None or not vendor.active:
        raise Denied("VENDOR_UNAVAILABLE", "A new invoice requires an active tenant vendor.")

    invoice = Invoice(
        id=f"invoice-{uuid4().hex[:16]}", tenant_id=actor.tenant_id,
        vendor_id=vendor.id, amount_minor=amount_minor, currency=currency,
        version=1, settled=False, reversed=False, idempotency_key=idempotency_key,
    )
    try:
        with session.begin_nested():
            session.add(invoice)
            session.flush()
    except IntegrityError as exc:
        existing = session.scalar(select(Invoice).where(
            Invoice.tenant_id == actor.tenant_id,
            Invoice.idempotency_key == idempotency_key,
        ))
        if existing is None or (existing.vendor_id, existing.amount_minor, existing.currency) != (vendor_id, amount_minor, currency):
            raise Denied("IDEMPOTENCY_CONFLICT", "This key is already bound to a different invoice.") from exc
        return existing

    accounts = session.scalars(select(FinanceAccount).where(
        FinanceAccount.tenant_id == actor.tenant_id,
        FinanceAccount.code.in_(["accounts_payable", "invoice_expense"]),
        FinanceAccount.currency == currency,
        FinanceAccount.active.is_(True),
    ).order_by(FinanceAccount.id).with_for_update()).all()
    account_by_code = {account.code: account for account in accounts}
    payable = account_by_code.get("accounts_payable")
    expense = account_by_code.get("invoice_expense")
    if payable is None or expense is None:
        raise Denied("FINANCE_ACCOUNT_MISSING", "The payable and expense accounts are required to post an invoice.")

    payable.balance_minor += amount_minor
    expense.balance_minor += amount_minor
    entry = LedgerEntry(
        tenant_id=actor.tenant_id, operation_id=None,
        debit_minor=amount_minor, credit_minor=amount_minor,
        currency=currency, entry_kind="invoice",
    )
    session.add(entry)
    session.flush()
    session.add(LedgerInvoiceLink(
        tenant_id=actor.tenant_id, entry_id=entry.id, invoice_id=invoice.id,
    ))
    session.add_all([
        LedgerPosting(
            tenant_id=actor.tenant_id, entry_id=entry.id,
            account_id=expense.id, side="debit", amount_minor=amount_minor,
            currency=currency,
        ),
        LedgerPosting(
            tenant_id=actor.tenant_id, entry_id=entry.id,
            account_id=payable.id, side="credit", amount_minor=amount_minor,
            currency=currency,
        ),
    ])
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="invoice.created", object_ref=invoice.id,
        payload={"vendor_id": vendor.id, "amount_minor": amount_minor,
                 "currency": currency, "ledger_entry_id": entry.id},
    )
    return invoice
