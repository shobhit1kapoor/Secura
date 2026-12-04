"""Add two-step, exact-version document sharing and signed retrieval records."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "8ac7c129d4e0"
down_revision: Union[str, Sequence[str], None] = "f3120b7e5a40"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_document_shares",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("principal_id", sa.String(36), nullable=False),
        sa.Column("recipient_id", sa.String(36), nullable=False),
        sa.Column("document_id", sa.String(100), nullable=False),
        sa.Column("document_version", sa.Integer(), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("projection_fields_json", sa.String(4000), nullable=False),
        sa.Column("capability_id", sa.String(36), nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False),
        sa.Column("effect_digest", sa.String(64), nullable=False),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("read_limit", sa.Integer(), nullable=False),
        sa.Column("read_count", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_id", sa.String(32), nullable=True),
        sa.Column("claims_json", sa.Text(), nullable=True),
        sa.Column("signature", sa.String(128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("committed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_document_share_tenant_id"),
        sa.UniqueConstraint("tenant_id", "principal_id", "idempotency_key", name="uq_secura_document_share_idempotency"),
        sa.ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_issuer_tenant"),
        sa.ForeignKeyConstraint(["tenant_id", "recipient_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_recipient_tenant"),
        sa.ForeignKeyConstraint(["tenant_id", "document_id", "document_version"], ["secura_protected_document_versions.tenant_id", "secura_protected_document_versions.document_id", "secura_protected_document_versions.version"], name="fk_secura_document_share_version"),
        sa.ForeignKeyConstraint(["tenant_id", "capability_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_document_share_capability_tenant"),
        sa.CheckConstraint("state IN ('prepared', 'committed', 'revoked')", name="ck_secura_document_share_state"),
        sa.CheckConstraint("read_limit > 0 AND read_count >= 0 AND read_count <= read_limit", name="ck_secura_document_share_read_bounds"),
    )
    op.create_index("ix_secura_document_shares_tenant_id", "secura_document_shares", ["tenant_id"])

    op.create_table(
        "secura_document_share_reads",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("share_id", sa.String(36), nullable=False),
        sa.Column("recipient_id", sa.String(36), nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False),
        sa.Column("read_number", sa.Integer(), nullable=False),
        sa.Column("projection_json", sa.Text(), nullable=False),
        sa.Column("projection_digest", sa.String(64), nullable=False),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("claims_json", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_document_share_read_tenant_id"),
        sa.UniqueConstraint("tenant_id", "share_id", "idempotency_key", name="uq_secura_document_share_read_idempotency"),
        sa.ForeignKeyConstraint(["tenant_id", "share_id"], ["secura_document_shares.tenant_id", "secura_document_shares.id"], name="fk_secura_document_share_read_share"),
        sa.ForeignKeyConstraint(["tenant_id", "recipient_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_share_read_recipient"),
        sa.CheckConstraint("read_number > 0", name="ck_secura_document_share_read_number"),
    )
    op.create_index("ix_secura_document_share_reads_tenant_id", "secura_document_share_reads", ["tenant_id"])


def downgrade() -> None:
    bind = op.get_bind()
    shares = bind.execute(sa.text("SELECT COUNT(*) FROM secura_document_shares")).scalar_one()
    reads = bind.execute(sa.text("SELECT COUNT(*) FROM secura_document_share_reads")).scalar_one()
    if shares or reads:
        raise RuntimeError("Refusing to drop document-share operations or signed retrieval history.")
    op.drop_index("ix_secura_document_share_reads_tenant_id", table_name="secura_document_share_reads")
    op.drop_table("secura_document_share_reads")
    op.drop_index("ix_secura_document_shares_tenant_id", table_name="secura_document_shares")
    op.drop_table("secura_document_shares")
