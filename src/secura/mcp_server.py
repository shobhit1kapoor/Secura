"""MCP bridge for the Secura protected-resource HTTP API.

This adapter does not reimplement policy or database writes. Every tool call is
authenticated to the Secura API and reaches the same trusted domain services.
"""
from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from .client import SecuraClient

# Keep the initial public name for existing examples that imported it.
SecuraAPIClient = SecuraClient


def create_server(api: SecuraClient | None = None) -> MCPServer:
    # Importing the module must not require a credential; MCP hosts load it
    # before dispatch, and each actual protected request validates config.
    client = api or SecuraClient(validate=False)
    server = MCPServer("Secura Protected Resources")

    @server.tool()
    def list_invoices(limit: int = 50) -> dict[str, Any]:
        """List invoices this authenticated Secura principal is allowed to inspect."""
        return client.list_invoices(limit)

    @server.tool()
    def read_invoice(invoice_id: str) -> dict[str, Any]:
        """Read one invoice projection, subject to the principal's live authority."""
        return client.read_invoice(invoice_id)

    @server.tool()
    def prepare_invoice_payment(invoice_id: str, idempotency_key: str) -> dict[str, Any]:
        """Prepare an exact invoice payment; a separate approver must authorize it before commit."""
        return client.prepare_payment(invoice_id, idempotency_key)

    @server.tool()
    def prepare_payment_reversal(original_operation_id: str, idempotency_key: str) -> dict[str, Any]:
        """Prepare an explicit reversal of a committed synthetic payment for separate approval."""
        return client.prepare_reversal(original_operation_id, idempotency_key)

    @server.tool()
    def get_payment_status(operation_id: str) -> dict[str, Any]:
        """Get the current state of one operation owned by this principal."""
        return client.payment_status(operation_id)

    @server.tool()
    def commit_payment(operation_id: str) -> dict[str, Any]:
        """Commit an already approved operation; Secura rechecks approval, authority, versions and budgets."""
        return client.commit_payment(operation_id)

    @server.tool()
    def delegate_capability(
        parent_grant_id: str, subject_id: str, actions: list[str],
        resources: list[str], limit_minor: int, expires_at: str,
    ) -> dict[str, Any]:
        """Delegate a bounded child grant from this agent's own active authority; Secura enforces attenuation."""
        return client.delegate_capability(
            parent_grant_id, subject_id, actions, resources, limit_minor, expires_at,
        )

    @server.tool()
    def get_payment_receipt(operation_id: str) -> dict[str, Any]:
        """Retrieve the signed outcome receipt for a committed operation owned by this principal."""
        return client.payment_receipt(operation_id)

    @server.tool()
    def list_accessible_documents() -> dict[str, Any]:
        """List document metadata and permitted fields without releasing document content."""
        return client.list_documents()

    @server.tool()
    def release_protected_document(document_id: str, idempotency_key: str) -> dict[str, Any]:
        """Release only the stored projection allowed by the live document capability; the returned projection is visible to the caller."""
        return client.release_document(document_id, idempotency_key)

    return server


mcp = create_server()


if __name__ == "__main__":
    mcp.run()
