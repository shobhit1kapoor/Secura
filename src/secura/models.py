from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from uuid import uuid4

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKeyConstraint, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Principal(Base):
    __tablename__ = "secura_principals"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_principal_tenant_id"),
        CheckConstraint("role IN ('agent', 'approver', 'admin')", name="ck_secura_principal_role"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(30))
    token_digest: Mapped[str] = mapped_column(String(64), unique=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class DemoSession(Base):
    """Short-lived, revocable access issued only for the configured synthetic demo tenant."""
    __tablename__ = "secura_demo_sessions"
    __table_args__ = (
        UniqueConstraint("token_digest", name="uq_secura_demo_session_token_digest"),
        ForeignKeyConstraint(
            ["tenant_id", "principal_id"],
            ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_demo_session_principal_tenant",
        ),
        CheckConstraint("role IN ('agent', 'approver')", name="ck_secura_demo_session_role"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    principal_id: Mapped[str] = mapped_column(String(36), index=True)
    role: Mapped[str] = mapped_column(String(30))
    token_digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeploymentState(Base):
    """Deployment-wide monotonic recovery epoch stored with protected state."""
    __tablename__ = "secura_deployment_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_secura_deployment_state_singleton"),
        CheckConstraint("recovery_epoch >= 1", name="ck_secura_recovery_epoch_positive"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    recovery_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class Vendor(Base):
    __tablename__ = "secura_vendors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_vendor_tenant_id"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_secura_vendor_idempotency"),
    )
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(200))
    destination: Mapped[str] = mapped_column(String(200))
    version: Mapped[int] = mapped_column(Integer, default=1)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), nullable=True)


class Invoice(Base):
    __tablename__ = "secura_invoices"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_invoice_tenant_id"),
        ForeignKeyConstraint(["tenant_id", "vendor_id"], ["secura_vendors.tenant_id", "secura_vendors.id"], name="fk_secura_invoice_vendor_tenant"),
        CheckConstraint("amount_minor > 0", name="ck_secura_invoice_positive_amount"),
        CheckConstraint("NOT reversed OR settled", name="ck_secura_invoice_reversal_settled"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_secura_invoice_idempotency"),
    )
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    vendor_id: Mapped[str] = mapped_column(String(100))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3))
    version: Mapped[int] = mapped_column(Integer, default=1)
    settled: Mapped[bool] = mapped_column(Boolean, default=False)
    reversed: Mapped[bool] = mapped_column(Boolean, default=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(200), nullable=True)


class Budget(Base):
    __tablename__ = "secura_budgets"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_secura_budget_tenant"),
        CheckConstraint("limit_minor >= 0 AND spent_minor >= 0 AND spent_minor <= limit_minor", name="ck_secura_budget_bounds"),
    )
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    limit_minor: Mapped[int] = mapped_column(BigInteger)
    spent_minor: Mapped[int] = mapped_column(BigInteger, default=0)
    currency: Mapped[str] = mapped_column(String(3), default="USD", server_default="USD")
    version: Mapped[int] = mapped_column(Integer, default=1)


class FinanceAccount(Base):
    """Tenant-owned account with a nonnegative balance on its normal side."""
    __tablename__ = "secura_finance_accounts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_finance_account_tenant_id"),
        UniqueConstraint("tenant_id", "code", name="uq_secura_finance_account_code"),
        ForeignKeyConstraint(["tenant_id"], ["secura_budgets.tenant_id"], name="fk_secura_finance_account_budget_tenant"),
        CheckConstraint("account_type IN ('asset', 'liability', 'equity', 'expense', 'revenue')", name="ck_secura_finance_account_type"),
        CheckConstraint("normal_side IN ('debit', 'credit')", name="ck_secura_finance_account_normal_side"),
        CheckConstraint("balance_minor >= 0", name="ck_secura_finance_account_nonnegative"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    code: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(100))
    account_type: Mapped[str] = mapped_column(String(20))
    normal_side: Mapped[str] = mapped_column(String(10))
    currency: Mapped[str] = mapped_column(String(3))
    balance_minor: Mapped[int] = mapped_column(BigInteger, default=0)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class CapabilityGrant(Base):
    """Immutable signed authority claims plus transactionally mutable usage/revocation state."""
    __tablename__ = "secura_capability_grants"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_capability_tenant_id"),
        ForeignKeyConstraint(["tenant_id", "issuer_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_capability_issuer_tenant"),
        ForeignKeyConstraint(["tenant_id", "subject_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_capability_subject_tenant"),
        ForeignKeyConstraint(["tenant_id", "parent_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_capability_parent_tenant"),
        CheckConstraint("limit_minor >= 0 AND spent_minor >= 0 AND delegated_minor >= 0 AND spent_minor + delegated_minor <= limit_minor", name="ck_secura_capability_conservation"),
        CheckConstraint("budget_unit IN ('USD_MINOR', 'DOCUMENT_READ')", name="ck_secura_capability_budget_unit"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    issuer_id: Mapped[str] = mapped_column(String(36))
    subject_id: Mapped[str] = mapped_column(String(36))
    parent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actions_json: Mapped[str] = mapped_column(String(2000))
    resources_json: Mapped[str] = mapped_column(String(4000))
    budget_unit: Mapped[str] = mapped_column(String(30), default="USD_MINOR", server_default="USD_MINOR")
    limit_minor: Mapped[int] = mapped_column(BigInteger)
    spent_minor: Mapped[int] = mapped_column(BigInteger, default=0)
    delegated_minor: Mapped[int] = mapped_column(BigInteger, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    key_id: Mapped[str] = mapped_column(String(32))
    claims_json: Mapped[str] = mapped_column(String(8000))
    signature: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    version: Mapped[int] = mapped_column(Integer, default=1)


class Operation(Base):
    __tablename__ = "secura_operations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_operation_tenant_id"),
        UniqueConstraint("tenant_id", "principal_id", "idempotency_key", name="uq_secura_idempotency"),
        ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_operation_agent_tenant"),
        ForeignKeyConstraint(["tenant_id", "approved_by"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_operation_approver_tenant"),
        ForeignKeyConstraint(["tenant_id", "decided_by"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_operation_decider_tenant"),
        ForeignKeyConstraint(["tenant_id", "invoice_id"], ["secura_invoices.tenant_id", "secura_invoices.id"], name="fk_secura_operation_invoice_tenant"),
        ForeignKeyConstraint(["tenant_id", "vendor_id"], ["secura_vendors.tenant_id", "secura_vendors.id"], name="fk_secura_operation_vendor_tenant"),
        ForeignKeyConstraint(["tenant_id", "capability_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_operation_capability_tenant"),
        ForeignKeyConstraint(["tenant_id", "reverses_operation_id"], ["secura_operations.tenant_id", "secura_operations.id"], name="fk_secura_operation_reversal_source"),
        CheckConstraint("amount_minor > 0", name="ck_secura_operation_positive_amount"),
        CheckConstraint("state IN ('awaiting_approval', 'authorized', 'committed', 'denied', 'expired')", name="ck_secura_operation_state"),
        CheckConstraint("action IN ('invoice.pay', 'invoice.reverse')", name="ck_secura_operation_action"),
        CheckConstraint("(action = 'invoice.pay' AND reverses_operation_id IS NULL) OR (action = 'invoice.reverse' AND reverses_operation_id IS NOT NULL)", name="ck_secura_operation_reversal_link"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    principal_id: Mapped[str] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(30), default="invoice.pay", server_default="invoice.pay")
    reverses_operation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(200))
    effect_digest: Mapped[str] = mapped_column(String(64))
    invoice_id: Mapped[str] = mapped_column(String(100))
    invoice_version: Mapped[int] = mapped_column(Integer)
    vendor_id: Mapped[str] = mapped_column(String(100))
    capability_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    vendor_version: Mapped[int] = mapped_column(Integer)
    destination: Mapped[str] = mapped_column(String(200))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3))
    state: Mapped[str] = mapped_column(String(30), default="prepared")
    approved_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    committed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_json: Mapped[str | None] = mapped_column(String(2000), nullable=True)


class LedgerEntry(Base):
    __tablename__ = "secura_ledger_entries"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_ledger_entry_tenant_id"),
        ForeignKeyConstraint(["tenant_id", "operation_id"], ["secura_operations.tenant_id", "secura_operations.id"], name="fk_secura_ledger_operation_tenant"),
        CheckConstraint("debit_minor = credit_minor AND debit_minor > 0", name="ck_secura_ledger_balanced_positive"),
        CheckConstraint("entry_kind IN ('opening', 'invoice', 'payment', 'reversal')", name="ck_secura_ledger_entry_kind"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    operation_id: Mapped[str | None] = mapped_column(String(36), unique=True, nullable=True)
    debit_minor: Mapped[int] = mapped_column(BigInteger)
    credit_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3))
    entry_kind: Mapped[str] = mapped_column(String(20), default="payment")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class LedgerInvoiceLink(Base):
    """Append-only binding from a journal entry to its invoice resource."""
    __tablename__ = "secura_ledger_invoice_links"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "entry_id"], ["secura_ledger_entries.tenant_id", "secura_ledger_entries.id"], name="fk_secura_ledger_invoice_link_entry"),
        ForeignKeyConstraint(["tenant_id", "invoice_id"], ["secura_invoices.tenant_id", "secura_invoices.id"], name="fk_secura_ledger_invoice_link_invoice"),
    )
    tenant_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    entry_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    invoice_id: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class LedgerPosting(Base):
    """One account-side line in a balanced tenant journal entry."""
    __tablename__ = "secura_ledger_postings"
    __table_args__ = (
        ForeignKeyConstraint(["tenant_id", "entry_id"], ["secura_ledger_entries.tenant_id", "secura_ledger_entries.id"], name="fk_secura_ledger_posting_entry"),
        ForeignKeyConstraint(["tenant_id", "account_id"], ["secura_finance_accounts.tenant_id", "secura_finance_accounts.id"], name="fk_secura_ledger_posting_account"),
        CheckConstraint("side IN ('debit', 'credit')", name="ck_secura_ledger_posting_side"),
        CheckConstraint("amount_minor > 0", name="ck_secura_ledger_posting_amount"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    entry_id: Mapped[str] = mapped_column(String(36))
    account_id: Mapped[str] = mapped_column(String(36))
    side: Mapped[str] = mapped_column(String(10))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class ExecutionReceipt(Base):
    """Signed statement of one committed operation and its durable local ledger effect."""
    __tablename__ = "secura_execution_receipts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_receipt_tenant_id"),
        UniqueConstraint("tenant_id", "operation_id", name="uq_secura_receipt_operation"),
        ForeignKeyConstraint(["tenant_id", "operation_id"], ["secura_operations.tenant_id", "secura_operations.id"], name="fk_secura_receipt_operation_tenant"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    operation_id: Mapped[str] = mapped_column(String(36))
    key_id: Mapped[str] = mapped_column(String(32))
    claims_json: Mapped[str] = mapped_column(String(8000))
    signature: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class DocumentTeam(Base):
    """Tenant-scoped group used as a second access boundary for protected documents."""
    __tablename__ = "secura_document_teams"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_document_team_tenant_id"),
        UniqueConstraint("tenant_id", "name", name="uq_secura_document_team_name"),
        ForeignKeyConstraint(["tenant_id", "owner_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_team_owner"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(100))
    owner_id: Mapped[str] = mapped_column(String(36))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class DocumentTeamMember(Base):
    """Soft-revocable membership; inactive rows preserve membership history."""
    __tablename__ = "secura_document_team_members"
    __table_args__ = (
        UniqueConstraint("tenant_id", "team_id", "principal_id", name="uq_secura_document_team_member"),
        ForeignKeyConstraint(["tenant_id", "team_id"], ["secura_document_teams.tenant_id", "secura_document_teams.id"], name="fk_secura_team_member_team"),
        ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_team_member_principal"),
        ForeignKeyConstraint(["tenant_id", "added_by"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_team_member_adder"),
        CheckConstraint("role IN ('manager', 'member')", name="ck_secura_document_team_member_role"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    team_id: Mapped[str] = mapped_column(String(36))
    principal_id: Mapped[str] = mapped_column(String(36))
    role: Mapped[str] = mapped_column(String(20), default="member")
    added_by: Mapped[str] = mapped_column(String(36))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProtectedDocument(Base):
    """Tenant-owned document identity and mutable pointer to its immutable current version."""
    __tablename__ = "secura_protected_documents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_document_tenant_id"),
        ForeignKeyConstraint(["tenant_id", "owner_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_owner_tenant"),
        ForeignKeyConstraint(["tenant_id", "team_id"], ["secura_document_teams.tenant_id", "secura_document_teams.id"], name="fk_secura_document_team"),
        CheckConstraint("version > 0", name="ck_secura_document_version_positive"),
    )
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    owner_id: Mapped[str] = mapped_column(String(36))
    team_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    title: Mapped[str] = mapped_column(String(200))
    classification: Mapped[str] = mapped_column(String(40))
    content_json: Mapped[str] = mapped_column(Text)
    projection_fields_json: Mapped[str] = mapped_column(String(4000))
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class ProtectedDocumentVersion(Base):
    """Immutable source snapshot and owner-controlled projection policy."""
    __tablename__ = "secura_protected_document_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "document_id", "version", name="uq_secura_document_version"),
        ForeignKeyConstraint(["tenant_id", "document_id"], ["secura_protected_documents.tenant_id", "secura_protected_documents.id"], name="fk_secura_document_version_document"),
        ForeignKeyConstraint(["tenant_id", "created_by"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_version_creator"),
        CheckConstraint("version > 0", name="ck_secura_document_version_number"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    document_id: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(200))
    classification: Mapped[str] = mapped_column(String(40))
    content_json: Mapped[str] = mapped_column(Text)
    projection_fields_json: Mapped[str] = mapped_column(String(4000))
    content_digest: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class DocumentDisclosure(Base):
    """Idempotent plaintext release record with signed, non-secret provenance claims."""
    __tablename__ = "secura_document_disclosures"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_disclosure_tenant_id"),
        UniqueConstraint("tenant_id", "principal_id", "idempotency_key", name="uq_secura_disclosure_idempotency"),
        ForeignKeyConstraint(["tenant_id", "document_id"], ["secura_protected_documents.tenant_id", "secura_protected_documents.id"], name="fk_secura_disclosure_document_tenant"),
        ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_disclosure_principal_tenant"),
        ForeignKeyConstraint(["tenant_id", "capability_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_disclosure_capability_tenant"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    document_id: Mapped[str] = mapped_column(String(100))
    principal_id: Mapped[str] = mapped_column(String(36))
    capability_id: Mapped[str] = mapped_column(String(36))
    idempotency_key: Mapped[str] = mapped_column(String(200))
    document_version: Mapped[int] = mapped_column(Integer)
    projection_json: Mapped[str] = mapped_column(Text)
    projection_digest: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(32))
    claims_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(128))
    released_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class DocumentShare(Base):
    """Prepared and committed authority to serve one exact document version to one recipient."""
    __tablename__ = "secura_document_shares"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_document_share_tenant_id"),
        UniqueConstraint("tenant_id", "principal_id", "idempotency_key", name="uq_secura_document_share_idempotency"),
        ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_issuer_tenant"),
        ForeignKeyConstraint(["tenant_id", "recipient_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_recipient_tenant"),
        ForeignKeyConstraint(["tenant_id", "document_id", "document_version"], ["secura_protected_document_versions.tenant_id", "secura_protected_document_versions.document_id", "secura_protected_document_versions.version"], name="fk_secura_document_share_version"),
        ForeignKeyConstraint(["tenant_id", "capability_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_document_share_capability_tenant"),
        CheckConstraint("state IN ('prepared', 'committed', 'revoked')", name="ck_secura_document_share_state"),
        CheckConstraint("read_limit > 0 AND read_count >= 0 AND read_count <= read_limit", name="ck_secura_document_share_read_bounds"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    principal_id: Mapped[str] = mapped_column(String(36))
    recipient_id: Mapped[str] = mapped_column(String(36))
    document_id: Mapped[str] = mapped_column(String(100))
    document_version: Mapped[int] = mapped_column(Integer)
    content_digest: Mapped[str] = mapped_column(String(64))
    projection_fields_json: Mapped[str] = mapped_column(String(4000))
    capability_id: Mapped[str] = mapped_column(String(36))
    idempotency_key: Mapped[str] = mapped_column(String(200))
    effect_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(20), default="prepared")
    read_limit: Mapped[int] = mapped_column(Integer)
    read_count: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    claims_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    signature: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    committed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DocumentShareRead(Base):
    """Idempotent, signed record of a recipient retrieving a shared projection."""
    __tablename__ = "secura_document_share_reads"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_document_share_read_tenant_id"),
        UniqueConstraint("tenant_id", "share_id", "idempotency_key", name="uq_secura_document_share_read_idempotency"),
        ForeignKeyConstraint(["tenant_id", "share_id"], ["secura_document_shares.tenant_id", "secura_document_shares.id"], name="fk_secura_document_share_read_share"),
        ForeignKeyConstraint(["tenant_id", "recipient_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_read_recipient"),
        CheckConstraint("read_number > 0", name="ck_secura_document_share_read_number"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    share_id: Mapped[str] = mapped_column(String(36))
    recipient_id: Mapped[str] = mapped_column(String(36))
    idempotency_key: Mapped[str] = mapped_column(String(200))
    read_number: Mapped[int] = mapped_column(Integer)
    projection_json: Mapped[str] = mapped_column(Text)
    projection_digest: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(32))
    claims_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(128))
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)


class AuditHead(Base):
    """Serialized per-tenant tip for the tamper-evident audit event chain."""
    __tablename__ = "secura_audit_heads"
    __table_args__ = (CheckConstraint("sequence >= 0", name="ck_secura_audit_head_sequence"),)
    tenant_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    sequence: Mapped[int] = mapped_column(BigInteger, default=0)
    last_digest: Mapped[str] = mapped_column(String(64), default="0" * 64)
    version: Mapped[int] = mapped_column(Integer, default=1)


class AuditEvent(Base):
    """Append-only, hash-linked record of a protected state transition."""
    __tablename__ = "secura_audit_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence", name="uq_secura_audit_event_sequence"),
        ForeignKeyConstraint(["tenant_id", "actor_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_audit_actor_tenant"),
        CheckConstraint("sequence > 0", name="ck_secura_audit_event_sequence"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    sequence: Mapped[int] = mapped_column(BigInteger)
    actor_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    event_type: Mapped[str] = mapped_column(String(80))
    object_ref: Mapped[str] = mapped_column(String(200))
    payload_json: Mapped[str] = mapped_column(Text)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    previous_digest: Mapped[str] = mapped_column(String(64))
    event_digest: Mapped[str] = mapped_column(String(64))


class EvidenceCheckpoint(Base):
    """Signed trust anchor for one exact tenant audit-chain prefix."""
    __tablename__ = "secura_evidence_checkpoints"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_secura_checkpoint_tenant_id"),
        UniqueConstraint("tenant_id", "sequence", name="uq_secura_checkpoint_sequence"),
        CheckConstraint("sequence > 0", name="ck_secura_checkpoint_sequence"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(100), index=True)
    sequence: Mapped[int] = mapped_column(BigInteger)
    event_digest: Mapped[str] = mapped_column(String(64))
    previous_checkpoint_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    key_id: Mapped[str] = mapped_column(String(32))
    claims_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
