from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from sqlalchemy import select

from .capabilities import issue_root_grant
from .documents import create_protected_document
from .db import SessionLocal
from .finance import initialize_finance_accounts
from .kernel import prepare_payment
from .models import Budget, Invoice, Principal, Vendor
from .signing import create_signing_key


def main() -> None:
    if os.getenv("SECURA_BOOTSTRAP_ENABLED") != "1":
        raise SystemExit("Set SECURA_BOOTSTRAP_ENABLED=1 for the local synthetic demo only.")
    agent_token = os.getenv("SECURA_DEMO_AGENT_TOKEN") or secrets.token_urlsafe(32)
    observer_agent_token = os.getenv("SECURA_DEMO_SECOND_AGENT_TOKEN") or secrets.token_urlsafe(32)
    approver_token = os.getenv("SECURA_DEMO_APPROVER_TOKEN") or secrets.token_urlsafe(32)
    admin_token = os.getenv("SECURA_DEMO_ADMIN_TOKEN") or secrets.token_urlsafe(32)
    try:
        create_signing_key()
    except RuntimeError:
        # The local workspace may already have a signing key; never rotate it
        # as a side effect of bootstrapping another isolated demo database.
        from .signing import active_key_id
        active_key_id()
    with SessionLocal.begin() as session:
        if session.scalar(select(Principal.id).limit(1)):
            raise SystemExit("Database already contains principals; refusing to reset or reseed it.")
        tenant = "secura-demo"
        agent = Principal(tenant_id=tenant, name="Procurement Agent", role="agent",
                          token_digest=hashlib.sha256(agent_token.encode()).hexdigest())
        observer_agent = Principal(tenant_id=tenant, name="Operations Agent", role="agent",
                                   token_digest=hashlib.sha256(observer_agent_token.encode()).hexdigest())
        approver = Principal(tenant_id=tenant, name="Demo Approver", role="approver",
                             token_digest=hashlib.sha256(approver_token.encode()).hexdigest())
        admin = Principal(tenant_id=tenant, name="Workspace Owner", role="admin",
                          token_digest=hashlib.sha256(admin_token.encode()).hexdigest())
        session.add_all([agent, observer_agent, approver, admin])
        session.flush()
        session.add(Vendor(id="vendor-01", tenant_id=tenant, name="Northwind Supplies",
                           destination="synthetic-account-001"))
        session.flush()
        session.add_all([
            Invoice(id="invoice-001", tenant_id=tenant, vendor_id="vendor-01",
                    amount_minor=125000, currency="USD"),
            Budget(id="finance-root", tenant_id=tenant, limit_minor=500000, spent_minor=0),
        ])
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, actor=admin)
        document = create_protected_document(
            session, actor=admin, document_id="vendor-review-q4",
            title="Q4 supplier review", classification="confidential",
            content={
                "vendor_name": "Northwind Supplies", "risk_score": 18,
                "renewal_date": "2027-03-31", "payment_terms": "Net 30",
                "bank_account": "SYNTHETIC-DO-NOT-RELEASE-8842",
                "discount_floor_pct": 22,
            },
            projection_fields=["vendor_name", "risk_score", "renewal_date", "payment_terms"],
        )
        issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay", "invoice.read"},
            resources={"invoice-001"}, limit_minor=500000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
        )
        prepare_payment(
            session, principal=agent, invoice_id="invoice-001",
            idempotency_key="secura-demo-initial-approval-001",
        )
        issue_root_grant(
            session, issuer=admin, subject=agent, actions={"document.read"},
            resources={document.id}, limit_minor=3,
            expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
            budget_unit="DOCUMENT_READ",
        )
    print("Demo data created. Save these local-only bearer tokens:")
    print(f"SECURA_DEMO_AGENT_TOKEN={agent_token}")
    print(f"SECURA_DEMO_SECOND_AGENT_TOKEN={observer_agent_token}")
    print(f"SECURA_DEMO_APPROVER_TOKEN={approver_token}")
    print(f"SECURA_DEMO_ADMIN_TOKEN={admin_token}")


if __name__ == "__main__":
    main()
