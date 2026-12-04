"""Add append-only invoice links for immutable journal entries."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d7192f502e"
down_revision: Union[str, Sequence[str], None] = "c82d10ab7310"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "secura_ledger_invoice_links",
        sa.Column("tenant_id", sa.String(100), nullable=False),
        sa.Column("entry_id", sa.String(36), nullable=False),
        sa.Column("invoice_id", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "entry_id"],
            ["secura_ledger_entries.tenant_id", "secura_ledger_entries.id"],
            name="fk_secura_ledger_invoice_link_entry",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "invoice_id"],
            ["secura_invoices.tenant_id", "secura_invoices.id"],
            name="fk_secura_ledger_invoice_link_invoice",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "entry_id"),
    )
    op.execute("""
        INSERT INTO secura_ledger_invoice_links (tenant_id, entry_id, invoice_id, created_at)
        SELECT entry.tenant_id, entry.id, operation.invoice_id, entry.created_at
        FROM secura_ledger_entries AS entry
        JOIN secura_operations AS operation
          ON operation.tenant_id = entry.tenant_id AND operation.id = entry.operation_id
        WHERE entry.entry_kind IN ('payment', 'reversal')
    """)
    op.execute("""
        INSERT INTO secura_ledger_invoice_links (tenant_id, entry_id, invoice_id, created_at)
        SELECT event.tenant_id, entry.id, event.object_ref, entry.created_at
        FROM secura_audit_events AS event
        JOIN secura_ledger_entries AS entry
          ON entry.tenant_id = event.tenant_id
         AND entry.id = (event.payload_json::jsonb ->> 'ledger_entry_id')
        WHERE event.event_type = 'invoice.created' AND entry.entry_kind = 'invoice'
        ON CONFLICT (tenant_id, entry_id) DO NOTHING
    """)
    op.execute("""
        CREATE FUNCTION secura_assert_ledger_invoice_link(p_tenant_id text, p_entry_id text)
        RETURNS void LANGUAGE plpgsql AS $$
        DECLARE
          kind text;
          operation_ref text;
          linked_invoice text;
          linked_count bigint;
          operation_invoice text;
        BEGIN
          SELECT entry_kind, operation_id INTO kind, operation_ref
          FROM secura_ledger_entries WHERE tenant_id=p_tenant_id AND id=p_entry_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'Linked journal entry is missing' USING ERRCODE='23514';
          END IF;
          SELECT count(*), min(invoice_id) INTO linked_count, linked_invoice
          FROM secura_ledger_invoice_links
          WHERE tenant_id=p_tenant_id AND entry_id=p_entry_id;
          IF kind = 'opening' THEN
            IF linked_count <> 0 THEN
              RAISE EXCEPTION 'Opening journal entries cannot identify a single invoice' USING ERRCODE='23514';
            END IF;
            RETURN;
          END IF;
          IF linked_count <> 1 THEN
            RAISE EXCEPTION 'Journal entry must have exactly one invoice link' USING ERRCODE='23514';
          END IF;
          IF operation_ref IS NOT NULL THEN
            SELECT invoice_id INTO operation_invoice FROM secura_operations
            WHERE tenant_id=p_tenant_id AND id=operation_ref;
            IF operation_invoice IS DISTINCT FROM linked_invoice THEN
              RAISE EXCEPTION 'Journal entry invoice link differs from its operation' USING ERRCODE='23514';
            END IF;
          ELSIF kind <> 'invoice' THEN
            RAISE EXCEPTION 'Protected effect journal entry has no operation link' USING ERRCODE='23514';
          END IF;
        END;
        $$;
    """)
    op.execute("""
        CREATE FUNCTION secura_reject_ledger_invoice_link_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'Secura journal invoice links are append-only' USING ERRCODE='55000';
        END;
        $$;
    """)
    op.execute("""
        CREATE FUNCTION secura_validate_ledger_invoice_link()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM secura_assert_ledger_invoice_link(NEW.tenant_id, NEW.id);
          RETURN NULL;
        END;
        $$;
    """)
    op.execute("""
        CREATE FUNCTION secura_validate_ledger_invoice_link_insert()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          PERFORM secura_assert_ledger_invoice_link(NEW.tenant_id, NEW.entry_id);
          RETURN NULL;
        END;
        $$;
    """)
    op.execute("""
        CREATE TRIGGER secura_ledger_invoice_link_append_only
        BEFORE UPDATE OR DELETE ON secura_ledger_invoice_links
        FOR EACH ROW EXECUTE FUNCTION secura_reject_ledger_invoice_link_mutation()
    """)
    op.execute("""
        CREATE CONSTRAINT TRIGGER secura_ledger_invoice_link_entry_valid
        AFTER INSERT ON secura_ledger_entries DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION secura_validate_ledger_invoice_link()
    """)
    op.execute("""
        CREATE CONSTRAINT TRIGGER secura_ledger_invoice_link_valid
        AFTER INSERT ON secura_ledger_invoice_links DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION secura_validate_ledger_invoice_link_insert()
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_invoice_link_valid ON secura_ledger_invoice_links")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_invoice_link_entry_valid ON secura_ledger_entries")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_invoice_link_append_only ON secura_ledger_invoice_links")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_ledger_invoice_link_insert()")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_ledger_invoice_link()")
    op.execute("DROP FUNCTION IF EXISTS secura_reject_ledger_invoice_link_mutation()")
    op.execute("DROP FUNCTION IF EXISTS secura_assert_ledger_invoice_link(text,text)")
    op.drop_table("secura_ledger_invoice_links")
