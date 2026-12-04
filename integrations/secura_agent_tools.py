"""Framework-neutral Secura tool functions shared by optional agent adapters."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from secura.client import SecuraClient

ToolFunction = Callable[..., dict[str, Any]]


def build_secura_functions(client: SecuraClient) -> dict[str, ToolFunction]:
    """Build safe-to-register agent functions around the authenticated API client.

    These functions do not authorize or mutate local resources themselves. In
    particular, approval is intentionally absent and must remain a separate
    operator action through Secura's trusted control plane.
    """

    def list_invoices(limit: int = 50) -> dict[str, Any]:
        """List invoices visible to this authenticated Secura principal."""
        return client.list_invoices(limit)

    def read_invoice(invoice_id: str) -> dict[str, Any]:
        """Read one invoice projection permitted to this principal."""
        return client.read_invoice(invoice_id)

    def prepare_invoice_payment(invoice_id: str, idempotency_key: str) -> dict[str, Any]:
        """Prepare an exact payment; an independent approver must approve before commit."""
        return client.prepare_payment(invoice_id, idempotency_key)

    def prepare_payment_reversal(
        original_operation_id: str, idempotency_key: str,
    ) -> dict[str, Any]:
        """Prepare a synthetic payment reversal for separate operator approval."""
        return client.prepare_reversal(original_operation_id, idempotency_key)

    def get_payment_status(operation_id: str) -> dict[str, Any]:
        """Read the status of an operation owned by this principal."""
        return client.payment_status(operation_id)

    def commit_payment(operation_id: str) -> dict[str, Any]:
        """Commit an operation only if Secura confirms live authority and approval."""
        return client.commit_payment(operation_id)

    def get_payment_receipt(operation_id: str) -> dict[str, Any]:
        """Retrieve the signed receipt for a committed operation."""
        return client.payment_receipt(operation_id)

    def list_accessible_documents() -> dict[str, Any]:
        """List permitted document metadata without releasing document content."""
        return client.list_documents()

    def release_protected_document(
        document_id: str, idempotency_key: str,
    ) -> dict[str, Any]:
        """Release the live-authorized projection, which becomes visible to this agent."""
        return client.release_document(document_id, idempotency_key)

    return {
        "list_invoices": list_invoices,
        "read_invoice": read_invoice,
        "prepare_invoice_payment": prepare_invoice_payment,
        "prepare_payment_reversal": prepare_payment_reversal,
        "get_payment_status": get_payment_status,
        "commit_payment": commit_payment,
        "get_payment_receipt": get_payment_receipt,
        "list_accessible_documents": list_accessible_documents,
        "release_protected_document": release_protected_document,
    }
