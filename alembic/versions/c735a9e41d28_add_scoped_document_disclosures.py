"""Add bounded capability units and idempotent protected-document releases."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c735a9e41d28"
down_revision: Union[str, Sequence[str], None] = "b14c09ef2f70"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "secura_capability_grants",
        sa.Column("budget_unit", sa.String(30), nullable=False, server_default="USD_MINOR"),
    )
    op.create_check_constraint(
        "ck_secura_capability_budget_unit", "secura_capability_grants",
        "budget_unit IN ('USD_MINOR', 'DOCUMENT_READ')",
    )
    op.create_table(
        "secura_protected_documents",
        sa.Column("id", sa.String(100), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("classification", sa.String(40), nullable=False),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.Column("projection_fields_json", sa.String(4000), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_document_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "owner_id"], ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_document_owner_tenant",
        ),
        sa.CheckConstraint("version > 0", name="ck_secura_document_version_positive"),
    )
    op.create_index("ix_secura_protected_documents_tenant_id", "secura_protected_documents", ["tenant_id"])
    op.create_table(
        "secura_document_disclosures",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("document_id", sa.String(100), nullable=False),
        sa.Column("principal_id", sa.String(36), nullable=False),
        sa.Column("capability_id", sa.String(36), nullable=False),
        sa.Column("idempotency_key", sa.String(200), nullable=False),
        sa.Column("document_version", sa.Integer(), nullable=False),
        sa.Column("projection_json", sa.Text(), nullable=False),
        sa.Column("projection_digest", sa.String(64), nullable=False),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("claims_json", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_disclosure_tenant_id"),
        sa.UniqueConstraint("tenant_id", "principal_id", "idempotency_key", name="uq_secura_disclosure_idempotency"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"], ["secura_protected_documents.tenant_id", "secura_protected_documents.id"],
            name="fk_secura_disclosure_document_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_disclosure_principal_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "capability_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"],
            name="fk_secura_disclosure_capability_tenant",
        ),
    )
    op.create_index("ix_secura_document_disclosures_tenant_id", "secura_document_disclosures", ["tenant_id"])


def downgrade() -> None:
    bind = op.get_bind()
    protected_documents = bind.execute(sa.text("SELECT COUNT(*) FROM secura_protected_documents")).scalar_one()
    disclosures = bind.execute(sa.text("SELECT COUNT(*) FROM secura_document_disclosures")).scalar_one()
    document_grants = bind.execute(sa.text(
        "SELECT COUNT(*) FROM secura_capability_grants WHERE budget_unit = 'DOCUMENT_READ'"
    )).scalar_one()
    if protected_documents or disclosures or document_grants:
        raise RuntimeError(
            "Refusing to drop protected document content, signed disclosures, or document-release authority. "
            "Export and explicitly remove this data before retrying the downgrade."
        )
    op.drop_index("ix_secura_document_disclosures_tenant_id", table_name="secura_document_disclosures")
    op.drop_table("secura_document_disclosures")
    op.drop_index("ix_secura_protected_documents_tenant_id", table_name="secura_protected_documents")
    op.drop_table("secura_protected_documents")
    op.drop_constraint("ck_secura_capability_budget_unit", "secura_capability_grants", type_="check")
    op.drop_column("secura_capability_grants", "budget_unit")
