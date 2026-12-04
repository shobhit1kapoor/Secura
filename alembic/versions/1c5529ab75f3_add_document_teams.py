"""Add tenant-scoped document teams and revocable membership."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "1c5529ab75f3"
down_revision: Union[str, Sequence[str], None] = "8ac7c129d4e0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_document_teams",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("owner_id", sa.String(36), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_document_team_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_secura_document_team_name"),
        sa.ForeignKeyConstraint(["tenant_id", "owner_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_document_team_owner"),
    )
    op.create_index("ix_secura_document_teams_tenant_id", "secura_document_teams", ["tenant_id"])
    op.create_table(
        "secura_document_team_members",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("team_id", sa.String(36), nullable=False),
        sa.Column("principal_id", sa.String(36), nullable=False),
        sa.Column("role", sa.String(20), nullable=False),
        sa.Column("added_by", sa.String(36), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "team_id", "principal_id", name="uq_secura_document_team_member"),
        sa.ForeignKeyConstraint(["tenant_id", "team_id"], ["secura_document_teams.tenant_id", "secura_document_teams.id"], name="fk_secura_team_member_team"),
        sa.ForeignKeyConstraint(["tenant_id", "principal_id"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_team_member_principal"),
        sa.ForeignKeyConstraint(["tenant_id", "added_by"], ["secura_principals.tenant_id", "secura_principals.id"], name="fk_secura_team_member_adder"),
        sa.CheckConstraint("role IN ('manager', 'member')", name="ck_secura_document_team_member_role"),
    )
    op.create_index("ix_secura_document_team_members_tenant_id", "secura_document_team_members", ["tenant_id"])
    op.add_column("secura_protected_documents", sa.Column("team_id", sa.String(36), nullable=True))
    op.create_foreign_key(
        "fk_secura_document_team", "secura_protected_documents", "secura_document_teams",
        ["tenant_id", "team_id"], ["tenant_id", "id"],
    )


def downgrade() -> None:
    op.drop_constraint("fk_secura_document_team", "secura_protected_documents", type_="foreignkey")
    op.drop_column("secura_protected_documents", "team_id")
    op.drop_index("ix_secura_document_team_members_tenant_id", table_name="secura_document_team_members")
    op.drop_table("secura_document_team_members")
    op.drop_index("ix_secura_document_teams_tenant_id", table_name="secura_document_teams")
    op.drop_table("secura_document_teams")
