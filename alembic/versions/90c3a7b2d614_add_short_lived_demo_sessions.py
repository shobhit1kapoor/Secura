"""Add short-lived, revocable synthetic-demo sessions."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "90c3a7b2d614"
down_revision: Union[str, Sequence[str], None] = "a981f71c5d30"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_demo_sessions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=100), nullable=False),
        sa.Column("principal_id", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=30), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("role IN ('agent', 'approver')", name="ck_secura_demo_session_role"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "principal_id"],
            ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_demo_session_principal_tenant",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_digest", name="uq_secura_demo_session_token_digest"),
    )
    op.create_index(
        "ix_secura_demo_sessions_tenant_id",
        "secura_demo_sessions",
        ["tenant_id"],
    )
    op.create_index(
        "ix_secura_demo_sessions_principal_id",
        "secura_demo_sessions",
        ["principal_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_secura_demo_sessions_principal_id", table_name="secura_demo_sessions")
    op.drop_index("ix_secura_demo_sessions_tenant_id", table_name="secura_demo_sessions")
    op.drop_table("secura_demo_sessions")
