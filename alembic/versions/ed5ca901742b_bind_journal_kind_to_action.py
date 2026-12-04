"""Require journal entry kind to match its protected operation action."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op


revision: str = "ed5ca901742b"
down_revision: Union[str, Sequence[str], None] = "d7192f502e"
branch_labels = None
depends_on = None


_FUNCTION = """
CREATE OR REPLACE FUNCTION secura_assert_ledger_invoice_link(p_tenant_id text, p_entry_id text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
  kind text;
  operation_ref text;
  linked_invoice text;
  linked_count bigint;
  operation_invoice text;
  operation_action text;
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
    SELECT invoice_id, action INTO operation_invoice, operation_action
    FROM secura_operations
    WHERE tenant_id=p_tenant_id AND id=operation_ref;
    IF operation_invoice IS DISTINCT FROM linked_invoice THEN
      RAISE EXCEPTION 'Journal entry invoice link differs from its operation' USING ERRCODE='23514';
    END IF;
    IF (kind = 'payment' AND operation_action <> 'invoice.pay')
       OR (kind = 'reversal' AND operation_action <> 'invoice.reverse') THEN
      RAISE EXCEPTION 'Journal entry kind differs from its protected action' USING ERRCODE='23514';
    END IF;
  ELSIF kind <> 'invoice' THEN
    RAISE EXCEPTION 'Protected effect journal entry has no operation link' USING ERRCODE='23514';
  END IF;
END;
$$;
"""


def upgrade() -> None:
    op.execute(_FUNCTION)


def downgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION secura_assert_ledger_invoice_link(p_tenant_id text, p_entry_id text)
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
