"""Add the synthetic delegation personas to an existing local demo tenant."""
from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import case, select

from secura.capabilities import issue_root_grant
from secura.audit import append_audit_event
from secura.db import SessionLocal
from secura.documents import create_protected_document
from secura.models import AuditHead, CapabilityGrant, Invoice, Principal, ProtectedDocument
from secura.signing import create_signing_key


def main() -> None:
    if os.getenv("SECURA_BOOTSTRAP_ENABLED") != "1":
        raise SystemExit("Set SECURA_BOOTSTRAP_ENABLED=1 for this local synthetic-only setup.")
    key_path = Path(os.getenv("SECURA_SIGNING_KEY_PATH", ".runtime/secura-ed25519.key"))
    if not key_path.exists():
        create_signing_key()
    new_agent_token = secrets.token_urlsafe(32)
    new_admin_token = secrets.token_urlsafe(32)
    agent_token_to_print = None
    admin_token_to_print = None
    with SessionLocal.begin() as session:
        tenant = "secura-demo"
        if session.get(AuditHead, tenant) is None:
            append_audit_event(
                session, tenant_id=tenant, actor_id=None,
                event_type="audit.chain.initialized", object_ref=tenant,
                payload={"scope": "newly activated chain; prior database history is not backfilled"},
            )
        primary = session.scalar(select(Principal).where(
            Principal.tenant_id == tenant, Principal.role == "agent",
        ).order_by(case((Principal.name == "Procurement Agent", 0), else_=1), Principal.name).limit(1))
        invoice = session.scalar(select(Invoice).where(
            Invoice.tenant_id == tenant, Invoice.id == "invoice-001",
        ))
        if primary is None or invoice is None:
            raise SystemExit("Expected the existing secura-demo tenant and invoice-001; no rows were changed.")
        second = session.scalar(select(Principal).where(
            Principal.tenant_id == tenant, Principal.name == "Operations Agent",
        ))
        if second is None:
            second = Principal(tenant_id=tenant, name="Operations Agent", role="agent",
                               token_digest=hashlib.sha256(new_agent_token.encode()).hexdigest())
            session.add(second)
            session.flush()
            agent_token_to_print = new_agent_token
        admin = session.scalar(select(Principal).where(
            Principal.tenant_id == tenant, Principal.role == "admin",
        ).order_by(Principal.id).limit(1))
        if admin is None:
            admin = Principal(tenant_id=tenant, name="Workspace Owner", role="admin",
                              token_digest=hashlib.sha256(new_admin_token.encode()).hexdigest())
            session.add(admin)
            session.flush()
            admin_token_to_print = new_admin_token
        root = session.scalar(select(CapabilityGrant.id).where(
            CapabilityGrant.tenant_id == tenant,
            CapabilityGrant.subject_id == primary.id,
            CapabilityGrant.parent_id.is_(None),
        ).limit(1))
        if root is None:
            issue_root_grant(
                session, issuer=admin, subject=primary, actions={"invoice.pay"},
                resources={invoice.id}, limit_minor=500000,
                expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
            )
        if not session.scalar(select(CapabilityGrant.id).where(
            CapabilityGrant.tenant_id == tenant,
            CapabilityGrant.subject_id == primary.id,
            CapabilityGrant.budget_unit == "USD_MINOR",
            CapabilityGrant.actions_json.contains("invoice.read"),
        ).limit(1)):
            issue_root_grant(
                session, issuer=admin, subject=primary, actions={"invoice.read"},
                resources={invoice.id}, limit_minor=500000,
                expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
            )
        document = session.scalar(select(ProtectedDocument).where(
            ProtectedDocument.tenant_id == tenant, ProtectedDocument.id == "vendor-review-q4",
        ))
        if document is None:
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
        if not session.scalar(select(CapabilityGrant.id).where(
            CapabilityGrant.tenant_id == tenant,
            CapabilityGrant.subject_id == primary.id,
            CapabilityGrant.budget_unit == "DOCUMENT_READ",
            CapabilityGrant.resources_json.contains(document.id),
        ).limit(1)):
            issue_root_grant(
                session, issuer=admin, subject=primary, actions={"document.read"},
                resources={document.id}, limit_minor=3,
                expires_at=datetime.now(timezone.utc) + timedelta(days=365 * 5),
                budget_unit="DOCUMENT_READ",
            )
    if agent_token_to_print:
        print(f"SECURA_DEMO_SECOND_AGENT_TOKEN={agent_token_to_print}")
    if admin_token_to_print:
        print(f"SECURA_DEMO_ADMIN_TOKEN={admin_token_to_print}")
    print("Local synthetic delegation demo configured. Existing resources and history were preserved.")


if __name__ == "__main__":
    main()
