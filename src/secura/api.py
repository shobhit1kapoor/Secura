from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Annotated, Literal
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.orm import Session

from .assurance import ASSURANCE_PROFILES, invoice_payment_profile, invoice_reversal_profile
from .audit import checkpoint_export, create_checkpoint, event_export
from .capabilities import authorize_invoice_read, delegate_grant, issue_root_grant, revoke_grant
from .cors import parse_cors_origins
from .db import SessionLocal, get_session
from .document_teams import (
    assign_document_team, create_document_team, list_document_teams,
    revoke_document_team_member, set_document_team_member,
)
from .documents import (
    commit_document_share, create_document_version, create_protected_document,
    list_accessible_documents, list_document_shares, list_document_versions,
    prepare_document_share, read_document_share, release_document,
    revoke_document_share,
)
from .finance import (
    create_invoice, create_vendor, list_finance_accounts, list_finance_ledger,
    list_vendors, update_vendor,
)
from .kernel import Denied, approve_payment, commit_payment, deny_payment, prepare_payment, prepare_reversal
from .models import AuditEvent, Budget, CapabilityGrant, DemoSession, EvidenceCheckpoint, ExecutionReceipt, Invoice, Operation, Principal, ProtectedDocument, Vendor
from .nlip import create_nlip_app
from .recovery_epoch import RecoveryEpochError, read_marker, verify_active_epoch
from .signing import active_key_id, verification_key_catalog, verification_key_record


app = FastAPI(title="Secura Protected Resource Runtime", version="0.1.0")
SessionDep = Annotated[Session, Depends(get_session)]


@app.on_event("startup")
def check_deployment_recovery_epoch() -> None:
    if os.getenv("SECURA_REQUIRE_RECOVERY_EPOCH") != "1":
        return
    marker_value = os.getenv("SECURA_DEPLOYMENT_EPOCH_FILE")
    if not marker_value:
        raise RuntimeError("SECURA_DEPLOYMENT_EPOCH_FILE is required for this deployment.")
    with SessionLocal() as session:
        app.state.deployment_recovery_epoch = verify_active_epoch(session, Path(marker_value))


@app.middleware("http")
async def fail_closed_during_recovery(request, call_next):
    if os.getenv("SECURA_REQUIRE_RECOVERY_EPOCH") != "1":
        return await call_next(request)
    try:
        marker_value = os.getenv("SECURA_DEPLOYMENT_EPOCH_FILE")
        if not marker_value:
            raise RecoveryEpochError("The external recovery epoch path is not configured.")
        marker = read_marker(Path(marker_value))
        active_epoch = getattr(app.state, "deployment_recovery_epoch", None)
        if marker["state"] != "active" or marker["epoch"] != active_epoch:
            raise RecoveryEpochError("Recovery is pending or the active deployment epoch changed.")
    except RecoveryEpochError as error:
        from fastapi.responses import JSONResponse

        return JSONResponse(status_code=503, content={
            "detail": {"code": "RECOVERY_REQUIRED", "message": str(error)},
        })
    return await call_next(request)


_cors_origins = parse_cors_origins(os.getenv("SECURA_CORS_ORIGINS", ""))
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,
    )


class PrepareRequest(BaseModel):
    invoice_id: str = Field(min_length=1, max_length=100)
    idempotency_key: str = Field(min_length=16, max_length=200)


class PrepareReversalRequest(BaseModel):
    original_operation_id: str = Field(min_length=1, max_length=36)
    idempotency_key: str = Field(min_length=16, max_length=200)


class VendorCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    destination: str = Field(min_length=1, max_length=200)
    idempotency_key: str = Field(min_length=16, max_length=200)


class VendorUpdateRequest(BaseModel):
    expected_version: int = Field(strict=True, gt=0)
    name: str = Field(min_length=1, max_length=200)
    destination: str = Field(min_length=1, max_length=200)
    active: bool


class InvoiceCreateRequest(BaseModel):
    vendor_id: str = Field(min_length=1, max_length=100)
    amount_minor: int = Field(strict=True, gt=0, le=9_000_000_000_000_000)
    currency: str = Field(min_length=3, max_length=3, pattern="^[A-Z]{3}$")
    idempotency_key: str = Field(min_length=16, max_length=200)


class DenyRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class RootGrantRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=36)
    actions: list[str] = Field(min_length=1, max_length=30)
    resources: list[str] = Field(min_length=1, max_length=100)
    limit_minor: int = Field(gt=0, le=9_000_000_000_000_000)
    expires_at: datetime
    budget_unit: Literal["USD_MINOR", "DOCUMENT_READ"] = "USD_MINOR"


class DocumentReleaseRequest(BaseModel):
    idempotency_key: str = Field(min_length=16, max_length=200)


class DocumentCreateRequest(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=200)
    classification: str = Field(min_length=1, max_length=40)
    content: dict[str, object]
    projection_fields: list[str] = Field(max_length=128)


class DocumentVersionRequest(BaseModel):
    expected_version: int = Field(gt=0)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    classification: str | None = Field(default=None, min_length=1, max_length=40)
    content: dict[str, object]
    projection_fields: list[str] = Field(max_length=128)


class DocumentSharePrepareRequest(BaseModel):
    recipient_id: str = Field(min_length=1, max_length=36)
    document_version: int = Field(gt=0)
    projection_fields: list[str] = Field(min_length=1, max_length=128)
    capability_id: str = Field(min_length=1, max_length=36)
    idempotency_key: str = Field(min_length=16, max_length=200)
    read_limit: int = Field(gt=0, le=1000)
    expires_at: datetime


class DocumentShareReadRequest(BaseModel):
    idempotency_key: str = Field(min_length=16, max_length=200)


class DocumentTeamCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class DocumentTeamMemberRequest(BaseModel):
    principal_id: str = Field(min_length=1, max_length=36)
    role: Literal["manager", "member"] = "member"


class DocumentTeamAssignRequest(BaseModel):
    team_id: str | None


class DelegateGrantRequest(BaseModel):
    subject_id: str = Field(min_length=1, max_length=36)
    actions: list[str] = Field(min_length=1, max_length=30)
    resources: list[str] = Field(min_length=1, max_length=100)
    limit_minor: int = Field(gt=0, le=9_000_000_000_000_000)
    expires_at: datetime


class PrincipalView(BaseModel):
    id: str
    tenant_id: str
    name: str
    role: str


def current_principal(authorization: Annotated[str | None, Header()] = None, session: Session = Depends(get_session)) -> Principal:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail={"code": "AUTH_REQUIRED"})
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail={"code": "AUTH_REQUIRED"})
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    principal = session.scalar(select(Principal).where(Principal.token_digest == digest))
    if principal is None and os.getenv("SECURA_DEMO_MODE") == "1":
        demo_session = session.scalar(select(DemoSession).where(
            DemoSession.token_digest == digest,
            DemoSession.revoked_at.is_(None),
        ))
        if demo_session is not None:
            now = datetime.now(timezone.utc)
            expires_at = demo_session.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at > now:
                principal = session.scalar(select(Principal).where(
                    Principal.id == demo_session.principal_id,
                    Principal.tenant_id == demo_session.tenant_id,
                    Principal.role == demo_session.role,
                    Principal.active.is_(True),
                ))
    if principal is None or not principal.active:
        raise HTTPException(status_code=401, detail={"code": "AUTH_REQUIRED"})
    return principal


PrincipalDep = Annotated[Principal, Depends(current_principal)]


@app.exception_handler(Denied)
def denied_handler(_request, exc: Denied):
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=409, content={"code": exc.code, "message": str(exc)})


@app.get("/health")
def health():
    return {"ok": True, "service": "secura"}


@app.get("/ready")
def ready(session: SessionDep):
    session.execute(text("SELECT 1"))
    return {"ok": True, "service": "secura", "database": "ready"}


@app.get("/api/v1/finance/accounts")
def get_finance_accounts(principal: PrincipalDep, session: SessionDep):
    return list_finance_accounts(session, actor=principal)


@app.get("/api/v1/finance/ledger")
def get_finance_ledger(principal: PrincipalDep, session: SessionDep):
    return list_finance_ledger(session, actor=principal)


@app.get("/api/v1/vendors")
def get_vendors(principal: PrincipalDep, session: SessionDep):
    return list_vendors(session, actor=principal)


@app.post("/api/v1/vendors", status_code=201)
def post_vendor(req: VendorCreateRequest, principal: PrincipalDep, session: SessionDep):
    try:
        vendor = create_vendor(
            session, actor=principal, name=req.name, destination=req.destination,
            idempotency_key=req.idempotency_key,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": vendor.id, "name": vendor.name, "destination": vendor.destination,
            "version": vendor.version, "active": vendor.active}


@app.put("/api/v1/vendors/{vendor_id}")
def put_vendor(
    vendor_id: str, req: VendorUpdateRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        vendor = update_vendor(
            session, actor=principal, vendor_id=vendor_id,
            expected_version=req.expected_version, name=req.name,
            destination=req.destination, active=req.active,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": vendor.id, "name": vendor.name, "destination": vendor.destination,
            "version": vendor.version, "active": vendor.active}


@app.post("/api/v1/invoices", status_code=201)
def post_invoice(req: InvoiceCreateRequest, principal: PrincipalDep, session: SessionDep):
    try:
        invoice = create_invoice(
            session, actor=principal, vendor_id=req.vendor_id,
            amount_minor=req.amount_minor, currency=req.currency,
            idempotency_key=req.idempotency_key,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": invoice.id, "vendor_id": invoice.vendor_id,
            "amount_minor": invoice.amount_minor, "currency": invoice.currency,
            "version": invoice.version, "settled": invoice.settled}


@app.get("/api/v1/invoices/{invoice_id}")
def read_invoice(invoice_id: str, principal: PrincipalDep, session: SessionDep):
    if principal.role not in {"agent", "approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    invoice = session.scalar(select(Invoice).where(
        Invoice.id == invoice_id, Invoice.tenant_id == principal.tenant_id
    ))
    if invoice is None:
        raise HTTPException(status_code=404, detail={"code": "RESOURCE_NOT_FOUND"})
    if principal.role == "agent":
        authorize_invoice_read(session, tenant_id=principal.tenant_id,
                               principal_id=principal.id, invoice_id=invoice.id)
    return {"id": invoice.id, "vendor_id": invoice.vendor_id, "amount_minor": invoice.amount_minor,
            "currency": invoice.currency, "version": invoice.version, "settled": invoice.settled,
            "reversed": invoice.reversed}


@app.get("/api/v1/invoices")
def list_invoices(principal: PrincipalDep, session: SessionDep, limit: int = Query(50, ge=1, le=100)):
    if principal.role not in {"agent", "approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    rows = session.execute(
        select(Invoice, Vendor).join(
            Vendor, (Vendor.id == Invoice.vendor_id) & (Vendor.tenant_id == Invoice.tenant_id)
        ).where(Invoice.tenant_id == principal.tenant_id)
        .order_by(Invoice.id).limit(limit)
    ).all()
    if principal.role == "agent":
        allowed = []
        for invoice, vendor in rows:
            try:
                authorize_invoice_read(session, tenant_id=principal.tenant_id,
                                       principal_id=principal.id, invoice_id=invoice.id)
                allowed.append((invoice, vendor))
            except Denied:
                continue
        rows = allowed
    invoice_ids = [invoice.id for invoice, _vendor in rows]
    payment_operation_ids: dict[str, str] = {}
    if invoice_ids:
        payment_operations = session.scalars(select(Operation).where(
            Operation.tenant_id == principal.tenant_id,
            Operation.invoice_id.in_(invoice_ids),
            Operation.action == "invoice.pay",
            Operation.state == "committed",
        ).order_by(Operation.created_at.desc(), Operation.id)).all()
        for payment_operation in payment_operations:
            payment_operation_ids.setdefault(payment_operation.invoice_id, payment_operation.id)
    return [{
        "id": invoice.id, "vendor_id": vendor.id, "vendor_name": vendor.name,
        "amount_minor": invoice.amount_minor, "currency": invoice.currency,
        "version": invoice.version, "settled": invoice.settled,
        "reversed": invoice.reversed,
        "original_payment_operation_id": payment_operation_ids.get(invoice.id),
    } for invoice, vendor in rows]


@app.get("/api/v1/documents")
def list_documents(principal: PrincipalDep, session: SessionDep):
    if principal.role == "admin":
        rows = session.scalars(select(ProtectedDocument).where(
            ProtectedDocument.tenant_id == principal.tenant_id,
        ).order_by(ProtectedDocument.title, ProtectedDocument.id).limit(100)).all()
        return [{
            "id": row.id, "title": row.title, "classification": row.classification,
            "version": row.version, "owner_id": row.owner_id,
            "team_id": row.team_id,
        } for row in rows]
    if principal.role != "agent":
        raise HTTPException(status_code=403, detail={"code": "AGENT_REQUIRED"})
    return list_accessible_documents(session, principal=principal)


@app.post("/api/v1/documents", status_code=201)
def create_document(req: DocumentCreateRequest, principal: PrincipalDep, session: SessionDep):
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail={"code": "DOCUMENT_OWNER_REQUIRED"})
    try:
        document = create_protected_document(
            session, actor=principal, document_id=req.id, title=req.title,
            classification=req.classification, content=req.content,
            projection_fields=req.projection_fields,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": document.id, "title": document.title,
            "classification": document.classification, "version": document.version,
            "owner_id": document.owner_id}


@app.get("/api/v1/document-teams")
def get_document_teams(principal: PrincipalDep, session: SessionDep):
    return list_document_teams(session, actor=principal)


@app.post("/api/v1/document-teams", status_code=201)
def create_document_team_route(req: DocumentTeamCreateRequest, principal: PrincipalDep, session: SessionDep):
    try:
        result = create_document_team(session, actor=principal, name=req.name)
        session.commit()
        return result
    except Exception:
        session.rollback()
        raise


@app.post("/api/v1/document-teams/{team_id}/members")
def add_document_team_member_route(
    team_id: str, req: DocumentTeamMemberRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        result = set_document_team_member(
            session, actor=principal, team_id=team_id,
            principal_id=req.principal_id, role=req.role,
        )
        session.commit()
        return result
    except Exception:
        session.rollback()
        raise


@app.post("/api/v1/document-teams/{team_id}/members/{principal_id}/revoke")
def revoke_document_team_member_route(
    team_id: str, principal_id: str,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        result = revoke_document_team_member(
            session, actor=principal, team_id=team_id, principal_id=principal_id,
        )
        session.commit()
        return result
    except Exception:
        session.rollback()
        raise


@app.put("/api/v1/documents/{document_id}/team")
def assign_document_team_route(
    document_id: str, req: DocumentTeamAssignRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        result = assign_document_team(
            session, actor=principal, document_id=document_id, team_id=req.team_id,
        )
        session.commit()
        return result
    except Exception:
        session.rollback()
        raise


@app.post("/api/v1/documents/{document_id}/versions", status_code=201)
def create_document_version_route(
    document_id: str, req: DocumentVersionRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        version = create_document_version(
            session, actor=principal, document_id=document_id,
            expected_version=req.expected_version, title=req.title,
            classification=req.classification, content=req.content,
            projection_fields=req.projection_fields,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {
        "id": version.id, "document_id": version.document_id,
        "version": version.version, "title": version.title,
        "classification": version.classification,
        "content_digest": version.content_digest,
        "created_by": version.created_by, "created_at": version.created_at.isoformat(),
    }


@app.get("/api/v1/documents/{document_id}/versions")
def get_document_versions(document_id: str, principal: PrincipalDep, session: SessionDep):
    return list_document_versions(session, actor=principal, document_id=document_id)


@app.post("/api/v1/documents/{document_id}/release", status_code=200)
def release_protected_document(document_id: str, req: DocumentReleaseRequest,
                              principal: PrincipalDep, session: SessionDep):
    try:
        released = release_document(session, principal=principal,
                                    document_id=document_id, idempotency_key=req.idempotency_key)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return released


@app.get("/api/v1/document-shares")
def get_document_shares(principal: PrincipalDep, session: SessionDep):
    return list_document_shares(session, actor=principal)


@app.post("/api/v1/documents/{document_id}/shares", status_code=201)
def prepare_document_share_route(
    document_id: str, req: DocumentSharePrepareRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        share = prepare_document_share(
            session, principal=principal, recipient_id=req.recipient_id,
            document_id=document_id, document_version=req.document_version,
            projection_fields=req.projection_fields, capability_id=req.capability_id,
            idempotency_key=req.idempotency_key, read_limit=req.read_limit,
            expires_at=req.expires_at,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return share


@app.post("/api/v1/document-shares/{share_id}/commit")
def commit_document_share_route(share_id: str, principal: PrincipalDep, session: SessionDep):
    try:
        share = commit_document_share(session, principal=principal, share_id=share_id)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return share


@app.post("/api/v1/document-shares/{share_id}/retrieve")
def retrieve_document_share_route(
    share_id: str, req: DocumentShareReadRequest,
    principal: PrincipalDep, session: SessionDep,
):
    try:
        result = read_document_share(
            session, recipient=principal, share_id=share_id,
            idempotency_key=req.idempotency_key,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return result


@app.post("/api/v1/document-shares/{share_id}/revoke")
def revoke_document_share_route(share_id: str, principal: PrincipalDep, session: SessionDep):
    try:
        share = revoke_document_share(session, actor=principal, share_id=share_id)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return share


def operation_payload(
    operation: Operation, principal_name: str | None = None, vendor_name: str | None = None
) -> dict[str, object]:
    return {
        "id": operation.id, "state": operation.state, "effect_digest": operation.effect_digest,
        "action": operation.action, "reverses_operation_id": operation.reverses_operation_id,
        "invoice_id": operation.invoice_id, "invoice_version": operation.invoice_version,
        "vendor_id": operation.vendor_id, "vendor_version": operation.vendor_version,
        "destination": operation.destination, "amount_minor": operation.amount_minor,
        "currency": operation.currency, "principal_id": operation.principal_id,
        "principal_name": principal_name, "vendor_name": vendor_name,
        "approved_by": operation.approved_by, "decided_by": operation.decided_by,
        "decision_note": operation.decision_note,
        "created_at": operation.created_at.isoformat(),
        "decided_at": operation.decided_at.isoformat() if operation.decided_at else None,
        "committed_at": operation.committed_at.isoformat() if operation.committed_at else None,
    }


@app.get("/api/v1/approvals/pending")
def pending_approvals(principal: PrincipalDep, session: SessionDep):
    if principal.role not in {"approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "APPROVER_REQUIRED"})
    rows = session.execute(
        select(Operation, Principal.name, Vendor.name)
        .join(Principal, (Principal.id == Operation.principal_id) & (Principal.tenant_id == Operation.tenant_id))
        .join(Vendor, (Vendor.id == Operation.vendor_id) & (Vendor.tenant_id == Operation.tenant_id))
        .where(Operation.tenant_id == principal.tenant_id, Operation.state == "awaiting_approval")
        .order_by(Operation.created_at.asc()).limit(100)
    ).all()
    return [operation_payload(operation, principal_name, vendor_name)
            for operation, principal_name, vendor_name in rows]


@app.get("/api/v1/operations")
def list_operations(
    principal: PrincipalDep,
    session: SessionDep,
    state: str | None = Query(None, pattern="^(awaiting_approval|authorized|committed|denied|expired)$"),
    limit: int = Query(50, ge=1, le=100),
):
    query = select(Operation).where(Operation.tenant_id == principal.tenant_id)
    if principal.role == "agent":
        query = query.where(Operation.principal_id == principal.id)
    elif principal.role not in {"approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    if state:
        query = query.where(Operation.state == state)
    operations = session.scalars(query.order_by(Operation.created_at.desc()).limit(limit)).all()
    return [operation_payload(operation) for operation in operations]


@app.get("/api/v1/overview")
def overview(principal: PrincipalDep, session: SessionDep):
    if principal.role not in {"agent", "approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    tenant = principal.tenant_id
    budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
    invoice_count = session.scalar(select(func.count()).select_from(Invoice).where(Invoice.tenant_id == tenant)) or 0
    pending_count = session.scalar(select(func.count()).select_from(Operation).where(
        Operation.tenant_id == tenant, Operation.state == "awaiting_approval"
    )) or 0
    committed_count = session.scalar(select(func.count()).select_from(Operation).where(
        Operation.tenant_id == tenant, Operation.state == "committed"
    )) or 0
    recent = session.scalars(select(Operation).where(
        Operation.tenant_id == tenant
    ).order_by(Operation.created_at.desc()).limit(8)).all()
    return {
        "tenant_id": tenant,
        "invoice_count": invoice_count,
        "pending_approvals": pending_count,
        "committed_operations": committed_count,
        "budget": ({"limit_minor": budget.limit_minor, "spent_minor": budget.spent_minor,
                    "currency": budget.currency, "version": budget.version} if budget else None),
        "recent_operations": [operation_payload(operation) for operation in recent],
    }


@app.post("/api/v1/payments/prepare", status_code=201)
def prepare(req: PrepareRequest, principal: PrincipalDep, session: SessionDep):
    try:
        operation = prepare_payment(session, principal=principal, invoice_id=req.invoice_id,
                                    idempotency_key=req.idempotency_key)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": operation.id, "state": operation.state, "action": operation.action,
            "effect_digest": operation.effect_digest,
            "invoice_id": operation.invoice_id, "vendor_id": operation.vendor_id,
            "destination": operation.destination, "amount_minor": operation.amount_minor,
            "currency": operation.currency, "invoice_version": operation.invoice_version,
            "vendor_version": operation.vendor_version}


@app.post("/api/v1/payments/reversals/prepare", status_code=201)
def prepare_payment_reversal_route(
    req: PrepareReversalRequest, principal: PrincipalDep, session: SessionDep,
):
    try:
        operation = prepare_reversal(
            session, principal=principal,
            original_operation_id=req.original_operation_id,
            idempotency_key=req.idempotency_key,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {
        "id": operation.id, "state": operation.state,
        "action": operation.action, "reverses_operation_id": operation.reverses_operation_id,
        "effect_digest": operation.effect_digest, "invoice_id": operation.invoice_id,
        "destination": operation.destination, "amount_minor": operation.amount_minor,
        "currency": operation.currency, "invoice_version": operation.invoice_version,
    }


@app.post("/api/v1/payments/{operation_id}/approve")
def approve(operation_id: str, principal: PrincipalDep, session: SessionDep):
    try:
        operation = approve_payment(session, operation_id=operation_id, approver=principal)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": operation.id, "state": operation.state, "action": operation.action,
            "effect_digest": operation.effect_digest}


@app.post("/api/v1/payments/{operation_id}/deny")
def deny(operation_id: str, req: DenyRequest, principal: PrincipalDep, session: SessionDep):
    try:
        operation = deny_payment(session, operation_id=operation_id, approver=principal, reason=req.reason)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return {"id": operation.id, "state": operation.state, "action": operation.action,
            "decided_by": operation.decided_by,
            "decision_note": operation.decision_note}


@app.post("/api/v1/payments/{operation_id}/commit")
def commit(operation_id: str, principal: PrincipalDep, session: SessionDep):
    try:
        outcome = commit_payment(session, operation_id=operation_id, principal=principal)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return outcome


@app.get("/api/v1/payments/{operation_id}")
def operation_status(operation_id: str, principal: PrincipalDep, session: SessionDep):
    from .models import Operation

    operation = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == principal.tenant_id
    ))
    if operation is None or operation.principal_id != principal.id and principal.role == "agent":
        raise HTTPException(status_code=404, detail={"code": "OPERATION_NOT_FOUND"})
    return {"id": operation.id, "state": operation.state,
            "action": operation.action, "reverses_operation_id": operation.reverses_operation_id,
            "effect_digest": operation.effect_digest, "result": operation.result_json}


@app.get("/api/v1/payments/{operation_id}/receipt")
def operation_receipt(operation_id: str, principal: PrincipalDep, session: SessionDep):
    operation = session.scalar(select(Operation).where(
        Operation.id == operation_id, Operation.tenant_id == principal.tenant_id,
    ))
    if operation is None or (principal.role == "agent" and operation.principal_id != principal.id):
        raise HTTPException(status_code=404, detail={"code": "OPERATION_NOT_FOUND"})
    if operation.state != "committed":
        raise HTTPException(status_code=409, detail={"code": "RECEIPT_NOT_READY"})
    receipt = session.scalar(select(ExecutionReceipt).where(
        ExecutionReceipt.tenant_id == principal.tenant_id,
        ExecutionReceipt.operation_id == operation.id,
    ))
    if receipt is None:
        raise HTTPException(status_code=404, detail={"code": "RECEIPT_NOT_FOUND"})
    return {"id": receipt.id, "operation_id": receipt.operation_id,
            "key_id": receipt.key_id, "claims": receipt.claims_json,
            "signature": receipt.signature}


@app.get("/api/v1/identity", response_model=PrincipalView)
def identity(principal: PrincipalDep):
    return principal


@app.post("/api/v1/demo/session", status_code=201)
def create_demo_session(session: SessionDep, response: Response):
    """Issue short-lived agent/approver sessions for one synthetic demo tenant."""
    if os.getenv("SECURA_DEMO_MODE") != "1":
        raise HTTPException(status_code=404, detail={"code": "DEMO_DISABLED"})
    tenant_id = os.getenv("SECURA_DEMO_TENANT_ID", "").strip()
    if not tenant_id:
        raise HTTPException(status_code=503, detail={"code": "DEMO_UNAVAILABLE"})
    try:
        ttl_seconds = int(os.getenv("SECURA_DEMO_SESSION_TTL_SECONDS", "14400"))
    except ValueError:
        ttl_seconds = 0
    if not 300 <= ttl_seconds <= 43200:
        raise HTTPException(status_code=503, detail={"code": "DEMO_UNAVAILABLE"})

    principals = session.scalars(select(Principal).where(
        Principal.tenant_id == tenant_id,
        Principal.name.in_(("Procurement Agent", "Demo Approver")),
        Principal.role.in_(("agent", "approver")),
        Principal.active.is_(True),
    )).all()
    principal_by_name = {principal.name: principal for principal in principals}
    if set(principal_by_name) != {"Procurement Agent", "Demo Approver"}:
        raise HTTPException(status_code=503, detail={"code": "DEMO_UNAVAILABLE"})

    now = datetime.now(timezone.utc)
    session.execute(delete(DemoSession).where(
        (DemoSession.expires_at <= now) | DemoSession.revoked_at.is_not(None),
    ))
    expires_at = now + timedelta(seconds=ttl_seconds)
    demo_sessions = []
    for principal in (principal_by_name["Procurement Agent"], principal_by_name["Demo Approver"]):
        token = secrets.token_urlsafe(32)
        session.add(DemoSession(
            tenant_id=principal.tenant_id,
            principal_id=principal.id,
            role=principal.role,
            token_digest=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            created_at=now,
            expires_at=expires_at,
        ))
        demo_sessions.append({
            "token": token,
            "principal": {
                "id": principal.id,
                "tenant_id": principal.tenant_id,
                "name": principal.name,
                "role": principal.role,
            },
        })
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {
        "expires_at": expires_at.isoformat(),
        "sessions": demo_sessions,
        "demo": True,
        "data_mode": "synthetic",
    }


@app.delete("/api/v1/demo/session", status_code=204)
def revoke_demo_session(
    principal: PrincipalDep,
    session: SessionDep,
    authorization: Annotated[str | None, Header()] = None,
):
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        demo_session = session.scalar(select(DemoSession).where(
            DemoSession.token_digest == digest,
            DemoSession.principal_id == principal.id,
            DemoSession.tenant_id == principal.tenant_id,
            DemoSession.revoked_at.is_(None),
        ))
        if demo_session is not None:
            demo_session.revoked_at = datetime.now(timezone.utc)
            session.commit()
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/integrations/profiles")
def integration_profiles(principal: PrincipalDep):
    if principal.role not in {"agent", "approver", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    return {
        "nlip_endpoint": "/nlip",
        "request_format": "structured/JSON",
        "application_schema": "secura-actions.v1",
        "protocol": {
            "message_standard": "ECMA-430:2025",
            "http_binding": "ECMA-431:2025",
            "endpoint": "/nlip",
            "case_insensitive_envelope_fields": True,
            "token_submessage_echo": True,
        },
        "profiles": ASSURANCE_PROFILES,
        "operations": [invoice_payment_profile(), invoice_reversal_profile()],
    }


def _require_audit_admin(principal: Principal) -> None:
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail={"code": "AUDITOR_REQUIRED"})


@app.post("/api/v1/audit/checkpoints", status_code=201)
def sign_audit_checkpoint(principal: PrincipalDep, session: SessionDep):
    _require_audit_admin(principal)
    try:
        checkpoint = create_checkpoint(session, tenant_id=principal.tenant_id, actor_id=principal.id)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return checkpoint_export(checkpoint)


@app.get("/api/v1/audit/checkpoints")
def list_audit_checkpoints(principal: PrincipalDep, session: SessionDep, limit: int = Query(20, ge=1, le=100)):
    _require_audit_admin(principal)
    rows = session.scalars(select(EvidenceCheckpoint).where(
        EvidenceCheckpoint.tenant_id == principal.tenant_id,
    ).order_by(EvidenceCheckpoint.sequence.desc()).limit(limit)).all()
    return [checkpoint_export(row) for row in rows]


@app.get("/api/v1/audit/export")
def export_audit_bundle(principal: PrincipalDep, session: SessionDep):
    _require_audit_admin(principal)
    checkpoint = session.scalar(select(EvidenceCheckpoint).where(
        EvidenceCheckpoint.tenant_id == principal.tenant_id,
    ).order_by(EvidenceCheckpoint.sequence.desc()).limit(1))
    if checkpoint is None:
        raise HTTPException(status_code=404, detail={"code": "CHECKPOINT_NOT_FOUND"})
    events = session.scalars(select(AuditEvent).where(
        AuditEvent.tenant_id == principal.tenant_id,
        AuditEvent.sequence <= checkpoint.sequence,
    ).order_by(AuditEvent.sequence).limit(5001)).all()
    if len(events) != checkpoint.sequence:
        raise HTTPException(status_code=413, detail={"code": "AUDIT_EXPORT_TOO_LARGE", "message": "This complete-chain export exceeds the 5,000-event preview limit."})
    checkpoints_desc = session.scalars(select(EvidenceCheckpoint).where(
        EvidenceCheckpoint.tenant_id == principal.tenant_id,
    ).order_by(EvidenceCheckpoint.sequence.desc()).limit(101)).all()
    if len(checkpoints_desc) > 100:
        raise HTTPException(status_code=413, detail={"code": "CHECKPOINT_EXPORT_TOO_LARGE", "message": "This complete checkpoint history exceeds the 100-checkpoint preview limit."})
    checkpoints = [checkpoint_export(row) for row in reversed(checkpoints_desc)]
    verification_keys = verification_key_catalog()
    return {
        "events": [event_export(event) for event in events],
        "checkpoint": checkpoint_export(checkpoint),
        "verification_key": verification_key_record(checkpoint.key_id),
        "checkpoints": checkpoints,
        "verification_keys": verification_keys,
    }


@app.get("/api/v1/audit/status")
def audit_status(principal: PrincipalDep, session: SessionDep):
    _require_audit_admin(principal)
    from .models import AuditHead
    head = session.get(AuditHead, principal.tenant_id)
    checkpoint_sequence = session.scalar(select(func.max(EvidenceCheckpoint.sequence)).where(
        EvidenceCheckpoint.tenant_id == principal.tenant_id,
    )) or 0
    return {
        "head_sequence": head.sequence if head else 0,
        "head_digest": head.last_digest if head else None,
        "checkpoint_sequence": checkpoint_sequence,
        "uncheckpointed_events": max(0, (head.sequence if head else 0) - checkpoint_sequence),
    }


def capability_payload(grant: CapabilityGrant) -> dict[str, object]:
    available = grant.limit_minor - grant.spent_minor - grant.delegated_minor
    return {
        "id": grant.id, "parent_id": grant.parent_id, "issuer_id": grant.issuer_id,
        "subject_id": grant.subject_id, "actions": json.loads(grant.actions_json),
        "resources": json.loads(grant.resources_json), "limit_minor": grant.limit_minor,
        "budget_unit": grant.budget_unit,
        "spent_minor": grant.spent_minor, "delegated_minor": grant.delegated_minor,
        "available_minor": available, "expires_at": grant.expires_at.isoformat(),
        "revoked_at": grant.revoked_at.isoformat() if grant.revoked_at else None,
        "key_id": grant.key_id, "signature": grant.signature, "claims": grant.claims_json,
    }


@app.get("/api/v1/capabilities/verification-key")
def capability_verification_key():
    key_id = active_key_id()
    return {**verification_key_record(key_id), "keys": verification_key_catalog()}


@app.get("/api/v1/capabilities/verification-keys/{key_id}")
def capability_verification_key_by_id(key_id: str):
    try:
        return verification_key_record(key_id)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=404, detail={"code": "VERIFICATION_KEY_NOT_FOUND"})


@app.get("/api/v1/principals/agents")
def list_tenant_agents(principal: PrincipalDep, session: SessionDep):
    if principal.role not in {"agent", "admin"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    rows = session.scalars(select(Principal).where(
        Principal.tenant_id == principal.tenant_id,
        Principal.role == "agent", Principal.active.is_(True), Principal.id != principal.id,
    ).order_by(Principal.name).limit(100)).all()
    return [{"id": row.id, "name": row.name, "role": row.role} for row in rows]


@app.get("/api/v1/capabilities")
def list_capabilities(principal: PrincipalDep, session: SessionDep):
    query = select(CapabilityGrant).where(CapabilityGrant.tenant_id == principal.tenant_id)
    if principal.role == "agent":
        query = query.where(or_(CapabilityGrant.subject_id == principal.id,
                                CapabilityGrant.issuer_id == principal.id))
    elif principal.role not in {"admin", "approver"}:
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN"})
    grants = session.scalars(query.order_by(CapabilityGrant.created_at.desc()).limit(100)).all()
    return [capability_payload(grant) for grant in grants]


@app.post("/api/v1/capabilities", status_code=201)
def create_root_capability(req: RootGrantRequest, principal: PrincipalDep, session: SessionDep):
    try:
        subject = session.scalar(select(Principal).where(
            Principal.id == req.subject_id, Principal.tenant_id == principal.tenant_id,
        ))
        if subject is None:
            raise Denied("DELEGATION_SUBJECT_INVALID", "The target principal was not found in this tenant.")
        grant = issue_root_grant(
            session, issuer=principal, subject=subject, actions=set(req.actions),
            resources=set(req.resources), limit_minor=req.limit_minor, expires_at=req.expires_at,
            budget_unit=req.budget_unit,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return capability_payload(grant)


@app.post("/api/v1/capabilities/{grant_id}/delegate", status_code=201)
def create_child_capability(grant_id: str, req: DelegateGrantRequest, principal: PrincipalDep, session: SessionDep):
    try:
        grant = delegate_grant(
            session, delegator=principal, parent_id=grant_id, subject_id=req.subject_id,
            actions=set(req.actions), resources=set(req.resources),
            limit_minor=req.limit_minor, expires_at=req.expires_at,
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    return capability_payload(grant)


@app.post("/api/v1/capabilities/{grant_id}/revoke")
def revoke_capability(grant_id: str, principal: PrincipalDep, session: SessionDep):
    try:
        grant = revoke_grant(session, actor=principal, grant_id=grant_id)
        session.commit()
    except Exception:
        session.rollback()
        raise
    return capability_payload(grant)


# The official NLIP server registers its own /nlip/ route. Mount it last at the
# root so the REST API routes above retain precedence.
app.mount("/", create_nlip_app(), name="secura-nlip")
