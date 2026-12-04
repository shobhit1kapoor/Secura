"""Snapshot protected document content and enforce immutable version rows."""
from __future__ import annotations

import hashlib
from typing import Sequence, Union
from uuid import uuid4

from alembic import op
import sqlalchemy as sa


revision: str = "f3120b7e5a40"
down_revision: Union[str, Sequence[str], None] = "dd4f4a0c8d17"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_protected_document_versions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("document_id", sa.String(100), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("classification", sa.String(40), nullable=False),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.Column("projection_fields_json", sa.String(4000), nullable=False),
        sa.Column("content_digest", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "document_id", "version", name="uq_secura_document_version"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"], ["secura_protected_documents.tenant_id", "secura_protected_documents.id"],
            name="fk_secura_document_version_document",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by"], ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_document_version_creator",
        ),
        sa.CheckConstraint("version > 0", name="ck_secura_document_version_number"),
    )
    op.create_index(
        "ix_secura_protected_document_versions_tenant_id",
        "secura_protected_document_versions", ["tenant_id"],
    )

    bind = op.get_bind()
    rows = bind.execute(sa.text(
        "SELECT tenant_id, id, version, title, classification, content_json, "
        "projection_fields_json, owner_id, updated_at FROM secura_protected_documents"
    )).mappings()
    version_table = sa.table(
        "secura_protected_document_versions",
        sa.column("id", sa.String), sa.column("tenant_id", sa.String),
        sa.column("document_id", sa.String), sa.column("version", sa.Integer),
        sa.column("title", sa.String), sa.column("classification", sa.String),
        sa.column("content_json", sa.Text), sa.column("projection_fields_json", sa.String),
        sa.column("content_digest", sa.String), sa.column("created_by", sa.String),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    records = []
    for row in rows:
        content_text = row["content_json"]
        fields_text = row["projection_fields_json"]
        digest = hashlib.sha256((content_text + "\0" + fields_text).encode("utf-8")).hexdigest()
        records.append({
            "id": str(uuid4()), "tenant_id": row["tenant_id"],
            "document_id": row["id"], "version": row["version"],
            "title": row["title"], "classification": row["classification"],
            "content_json": content_text, "projection_fields_json": fields_text,
            "content_digest": digest, "created_by": row["owner_id"],
            "created_at": row["updated_at"],
        })
    if records:
        op.bulk_insert(version_table, records)

    if bind.dialect.name == "postgresql":
        op.execute(sa.text("""
            CREATE FUNCTION secura_reject_document_version_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'protected document versions are immutable';
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER secura_document_version_immutable
            BEFORE UPDATE OR DELETE ON secura_protected_document_versions
            FOR EACH ROW EXECUTE FUNCTION secura_reject_document_version_mutation()
        """))


def downgrade() -> None:
    bind = op.get_bind()
    versions = bind.execute(sa.text("SELECT COUNT(*) FROM secura_protected_document_versions")).scalar_one()
    if versions:
        raise RuntimeError("Refusing to drop immutable document-version history during downgrade.")
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS secura_document_version_immutable ON secura_protected_document_versions")
        op.execute("DROP FUNCTION IF EXISTS secura_reject_document_version_mutation()")
    op.drop_index("ix_secura_protected_document_versions_tenant_id", table_name="secura_protected_document_versions")
    op.drop_table("secura_protected_document_versions")
