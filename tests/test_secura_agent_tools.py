from __future__ import annotations

import unittest
from typing import Any

from integrations.secura_agent_tools import build_secura_functions


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str) -> Any:
        def call(*args: Any) -> dict[str, Any]:
            self.calls.append((name, args))
            return {"ok": True, "data": {"operation": name}}

        return call


class SecuraAgentToolTests(unittest.TestCase):
    def test_tool_catalog_has_no_approval_or_admin_capability(self) -> None:
        client = FakeClient()
        tools = build_secura_functions(client)  # type: ignore[arg-type]
        self.assertEqual(set(tools), {
            "list_invoices", "read_invoice", "prepare_invoice_payment",
            "prepare_payment_reversal", "get_payment_status", "commit_payment",
            "get_payment_receipt", "list_accessible_documents",
            "release_protected_document",
        })
        self.assertFalse(any("approve" in name or "admin" in name for name in tools))

    def test_agent_calls_are_forwarded_to_the_shared_secura_client(self) -> None:
        client = FakeClient()
        tools = build_secura_functions(client)  # type: ignore[arg-type]
        result = tools["prepare_invoice_payment"]("invoice-7", "idempotency-key-0001")
        self.assertEqual(result, {"ok": True, "data": {"operation": "prepare_payment"}})
        self.assertEqual(client.calls, [("prepare_payment", ("invoice-7", "idempotency-key-0001"))])

    def test_document_release_warns_that_the_projection_reaches_the_agent(self) -> None:
        text = build_secura_functions(FakeClient())["release_protected_document"].__doc__
        self.assertIn("visible to this agent", text or "")


if __name__ == "__main__":
    unittest.main()
