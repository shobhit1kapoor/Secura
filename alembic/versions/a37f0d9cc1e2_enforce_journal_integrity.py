"""Enforce append-only balanced journal and account balance reconciliation."""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op


revision: str = "a37f0d9cc1e2"
down_revision: Union[str, Sequence[str], None] = "40aa8819c71f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE FUNCTION secura_assert_ledger_entry(p_tenant_id text, p_entry_id text)
    RETURNS void LANGUAGE plpgsql AS $$
    DECLARE
      expected_debit bigint;
      expected_credit bigint;
      actual_debit numeric;
      actual_credit numeric;
      posting_count bigint;
    BEGIN
      SELECT debit_minor, credit_minor INTO expected_debit, expected_credit
      FROM secura_ledger_entries WHERE tenant_id=p_tenant_id AND id=p_entry_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Ledger entry % is missing', p_entry_id USING ERRCODE='23514';
      END IF;
      SELECT count(*), COALESCE(sum(amount_minor) FILTER (WHERE side='debit'),0),
             COALESCE(sum(amount_minor) FILTER (WHERE side='credit'),0)
      INTO posting_count, actual_debit, actual_credit
      FROM secura_ledger_postings WHERE tenant_id=p_tenant_id AND entry_id=p_entry_id;
      IF posting_count < 2 OR actual_debit <> actual_credit
         OR actual_debit <> expected_debit OR actual_credit <> expected_credit THEN
        RAISE EXCEPTION 'Ledger entry % is not balanced against its postings', p_entry_id USING ERRCODE='23514';
      END IF;
      IF EXISTS (
        SELECT 1 FROM secura_ledger_postings p
        JOIN secura_finance_accounts a ON a.tenant_id=p.tenant_id AND a.id=p.account_id
        WHERE p.tenant_id=p_tenant_id AND p.entry_id=p_entry_id
          AND (p.currency <> a.currency OR p.currency <> (
            SELECT e.currency FROM secura_ledger_entries e WHERE e.tenant_id=p_tenant_id AND e.id=p_entry_id
          ))
      ) THEN
        RAISE EXCEPTION 'Ledger entry % contains a currency mismatch', p_entry_id USING ERRCODE='23514';
      END IF;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_validate_ledger_entry_insert()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM secura_assert_ledger_entry(NEW.tenant_id, NEW.id);
      RETURN NULL;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_validate_ledger_posting_insert()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM secura_assert_ledger_entry(NEW.tenant_id, NEW.entry_id);
      RETURN NULL;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_assert_account_balance(p_tenant_id text, p_account_id text)
    RETURNS void LANGUAGE plpgsql AS $$
    DECLARE
      expected_balance bigint;
      account_normal_side text;
      actual_balance numeric;
    BEGIN
      SELECT balance_minor, normal_side INTO expected_balance, account_normal_side
      FROM secura_finance_accounts WHERE tenant_id=p_tenant_id AND id=p_account_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Finance account % is missing', p_account_id USING ERRCODE='23514';
      END IF;
      SELECT COALESCE(sum(CASE WHEN side=account_normal_side THEN amount_minor ELSE -amount_minor END),0)
      INTO actual_balance FROM secura_ledger_postings
      WHERE tenant_id=p_tenant_id AND account_id=p_account_id;
      IF actual_balance <> expected_balance THEN
        RAISE EXCEPTION 'Finance account % balance does not match its journal', p_account_id USING ERRCODE='23514';
      END IF;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_validate_finance_account_balance()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM secura_assert_account_balance(NEW.tenant_id, NEW.id);
      RETURN NULL;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_validate_posted_account_balance()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      PERFORM secura_assert_account_balance(NEW.tenant_id, NEW.account_id);
      RETURN NULL;
    END;
    $$;
    """)
    op.execute("""
    CREATE FUNCTION secura_reject_ledger_mutation()
    RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      RAISE EXCEPTION 'Secura journal entries and postings are append-only' USING ERRCODE='55000';
    END;
    $$;
    """)
    op.execute("""
    CREATE TRIGGER secura_ledger_entry_append_only
    BEFORE UPDATE OR DELETE ON secura_ledger_entries
    FOR EACH ROW EXECUTE FUNCTION secura_reject_ledger_mutation()
    """)
    op.execute("""
    CREATE TRIGGER secura_ledger_posting_append_only
    BEFORE UPDATE OR DELETE ON secura_ledger_postings
    FOR EACH ROW EXECUTE FUNCTION secura_reject_ledger_mutation()
    """)
    op.execute("""
    CREATE CONSTRAINT TRIGGER secura_ledger_entry_balanced
    AFTER INSERT ON secura_ledger_entries DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION secura_validate_ledger_entry_insert()
    """)
    op.execute("""
    CREATE CONSTRAINT TRIGGER secura_ledger_postings_balanced
    AFTER INSERT ON secura_ledger_postings DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION secura_validate_ledger_posting_insert()
    """)
    op.execute("""
    CREATE CONSTRAINT TRIGGER secura_finance_account_balance_matches
    AFTER INSERT OR UPDATE ON secura_finance_accounts DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION secura_validate_finance_account_balance()
    """)
    op.execute("""
    CREATE CONSTRAINT TRIGGER secura_posted_account_balance_matches
    AFTER INSERT ON secura_ledger_postings DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION secura_validate_posted_account_balance()
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS secura_posted_account_balance_matches ON secura_ledger_postings")
    op.execute("DROP TRIGGER IF EXISTS secura_finance_account_balance_matches ON secura_finance_accounts")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_postings_balanced ON secura_ledger_postings")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_entry_balanced ON secura_ledger_entries")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_posting_append_only ON secura_ledger_postings")
    op.execute("DROP TRIGGER IF EXISTS secura_ledger_entry_append_only ON secura_ledger_entries")
    op.execute("DROP FUNCTION IF EXISTS secura_reject_ledger_mutation()")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_posted_account_balance()")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_finance_account_balance()")
    op.execute("DROP FUNCTION IF EXISTS secura_assert_account_balance(text,text)")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_ledger_posting_insert()")
    op.execute("DROP FUNCTION IF EXISTS secura_validate_ledger_entry_insert()")
    op.execute("DROP FUNCTION IF EXISTS secura_assert_ledger_entry(text,text)")
