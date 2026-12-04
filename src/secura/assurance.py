"""Machine-readable limits for resource integration guarantees."""
from __future__ import annotations


ASSURANCE_PROFILES = {
    "native_transactional": {
        "description": "Authority checks, single-use operation state, and local protected-resource mutation share one database transaction.",
        "atomicity": "local_database_transaction",
        "remote_side_effects": False,
    },
    "mediated_idempotent_remote": {
        "description": "Secura gates dispatch; the remote service must provide documented idempotency and reconciliation semantics.",
        "atomicity": "conditional_remote_idempotency",
        "remote_side_effects": True,
    },
    "mediated_best_effort": {
        "description": "Secura gates dispatch, but cannot atomically couple a remote effect with its local authority state.",
        "atomicity": "not_atomic_across_systems",
        "remote_side_effects": True,
    },
    "unmediated": {
        "description": "The operation can bypass Secura and receives no Secura enforcement guarantee.",
        "atomicity": "none",
        "remote_side_effects": None,
    },
}


def invoice_payment_profile() -> dict[str, object]:
    return {
        "operation": "invoice.pay",
        "profile": "native_transactional",
        "guarantees": [
            "effect_digest_matches_approved_fields",
            "invoice_and_vendor_versions_rechecked_at_commit",
            "shared_tenant_budget_and_ledger_commit_with_invoice_mutation",
            "delegated_capability_ancestry_and_budget_rechecked_at_commit",
            "idempotent_commit_retry_returns_the_recorded_result",
            "signed_execution_receipt_commits_with_local_effect",
        ],
        "limitations": [
            "synthetic_local_invoice_resource",
            "no_external_payment_network_call",
        ],
    }


def invoice_reversal_profile() -> dict[str, object]:
    return {
        "operation": "invoice.reverse",
        "profile": "native_transactional",
        "guarantees": [
            "requires_a_committed_source_payment_and_valid_signed_receipt",
            "requires_a_separate_scoped_reversal_capability_and_operator_approval",
            "restores_cash_payables_and_net_budget_in_one_balanced_journal_transaction",
            "reversal_is_idempotent_and_cannot_be_committed_twice",
            "invoice_remains_settled_and_is_marked_reversed",
        ],
        "limitations": [
            "synthetic_local_accounting_reversal_only",
            "does_not_claw_back_or_reverse_an_external_bank_transfer",
        ],
    }

