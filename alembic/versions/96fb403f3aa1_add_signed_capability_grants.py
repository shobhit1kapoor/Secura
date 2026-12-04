"""Add signed hierarchical capability grants."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "96fb403f3aa1"
down_revision: Union[str, Sequence[str], None] = "4e8949b32ab4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_capability_grants",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("issuer_id", sa.String(36), nullable=False),
        sa.Column("subject_id", sa.String(36), nullable=False),
        sa.Column("parent_id", sa.String(36), nullable=True),
        sa.Column("actions_json", sa.String(2000), nullable=False),
        sa.Column("resources_json", sa.String(4000), nullable=False),
        sa.Column("limit_minor", sa.BigInteger(), nullable=False),
        sa.Column("spent_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("delegated_minor", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("claims_json", sa.String(8000), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_capability_tenant_id"),
        sa.ForeignKeyConstraint(["tenant_id", "issuer_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_capability_issuer_tenant"),
        sa.ForeignKeyConstraint(["tenant_id", "subject_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_capability_subject_tenant"),
        sa.ForeignKeyConstraint(["tenant_id", "parent_id"], ["secura_capability_grants.tenant_id", "secura_capability_grants.id"], name="fk_secura_capability_parent_tenant"),
        sa.CheckConstraint("limit_minor >= 0 AND spent_minor >= 0 AND delegated_minor >= 0 AND spent_minor + delegated_minor <= limit_minor", name="ck_secura_capability_conservation"),
    )
    op.create_index("ix_secura_capability_grants_tenant_id", "secura_capability_grants", ["tenant_id"])
    op.add_column("secura_operations", sa.Column("capability_id", sa.String(36), nullable=True))
    op.create_foreign_key(
        "fk_secura_operation_capability_tenant", "secura_operations", "secura_capability_grants",
        ["tenant_id", "capability_id"], ["tenant_id", "id"],
    )


def downgrade() -> None:
    op.drop_constraint("fk_secura_operation_capability_tenant", "secura_operations", type_="foreignkey")
    op.drop_column("secura_operations", "capability_id")
    op.drop_index("ix_secura_capability_grants_tenant_id", table_name="secura_capability_grants")
    op.drop_table("secura_capability_grants")
