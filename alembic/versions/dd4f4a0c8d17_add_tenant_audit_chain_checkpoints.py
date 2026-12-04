"""Add chained protected-operation audit events and signed checkpoints."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "dd4f4a0c8d17"
down_revision: Union[str, Sequence[str], None] = "c735a9e41d28"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_audit_heads",
        sa.Column("tenant_id", sa.String(100), primary_key=True),
        sa.Column("sequence", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("last_digest", sa.String(64), nullable=False, server_default="" + "0" * 64),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.CheckConstraint("sequence >= 0", name="ck_secura_audit_head_sequence"),
    )
    op.create_table(
        "secura_audit_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("actor_id", sa.String(36), nullable=True),
        sa.Column("event_type", sa.String(80), nullable=False),
        sa.Column("object_ref", sa.String(200), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("previous_digest", sa.String(64), nullable=False),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_secura_audit_event_sequence"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "actor_id"], ["secura_principals.tenant_id", "secura_principals.id"],
            name="fk_secura_audit_actor_tenant",
        ),
        sa.CheckConstraint("sequence > 0", name="ck_secura_audit_event_sequence"),
    )
    op.create_index("ix_secura_audit_events_tenant_id", "secura_audit_events", ["tenant_id"])
    op.create_table(
        "secura_evidence_checkpoints",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("event_digest", sa.String(64), nullable=False),
        sa.Column("previous_checkpoint_digest", sa.String(64), nullable=True),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("claims_json", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_secura_checkpoint_tenant_id"),
        sa.UniqueConstraint("tenant_id", "sequence", name="uq_secura_checkpoint_sequence"),
        sa.CheckConstraint("sequence > 0", name="ck_secura_checkpoint_sequence"),
    )
    op.create_index("ix_secura_evidence_checkpoints_tenant_id", "secura_evidence_checkpoints", ["tenant_id"])


def downgrade() -> None:
    bind = op.get_bind()
    checkpoints = bind.execute(sa.text("SELECT COUNT(*) FROM secura_evidence_checkpoints")).scalar_one()
    events = bind.execute(sa.text("SELECT COUNT(*) FROM secura_audit_events")).scalar_one()
    if checkpoints or events:
        raise RuntimeError("Refusing to delete retained audit events or signed checkpoints during downgrade.")
    op.drop_index("ix_secura_evidence_checkpoints_tenant_id", table_name="secura_evidence_checkpoints")
    op.drop_table("secura_evidence_checkpoints")
    op.drop_index("ix_secura_audit_events_tenant_id", table_name="secura_audit_events")
    op.drop_table("secura_audit_events")
    op.drop_table("secura_audit_heads")
