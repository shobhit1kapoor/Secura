from __future__ import annotations

import asyncio
import unittest
from typing import Any
from unittest.mock import patch

from mcp import Client

from secura.client import SecuraClient
from secura.mcp_server import create_server


class FakeResponse:
    def __init__(self, status_code: int, body: object) -> None:
        self.status_code = status_code
        self.body = body

    def json(self) -> object:
        return self.body


class SecuraMCPBridgeTests(unittest.TestCase):
    def test_official_mcp_client_calls_secura_bridge_and_keeps_approval_separate(self):
        client_api = SecuraClient("http://127.0.0.1:8000", "agent-token")
        server = create_server(client_api)

        async def exercise() -> tuple[list[str], Any, Any]:
            async with Client(server) as client:
                tools = await client.list_tools()
                invoice_result = await client.call_tool("list_invoices", {"limit": 10})
                prepare_result = await client.call_tool("prepare_invoice_payment", {
                    "invoice_id": "invoice-1",
                    "idempotency_key": "mcp-payment-idempotency-001",
                })
                return [tool.name for tool in tools.tools], invoice_result.structured_content, prepare_result.structured_content

        with patch("secura.client.requests.request", side_effect=[
            FakeResponse(200, [{"id": "invoice-1", "settled": False}]),
            FakeResponse(201, {"id": "operation-1", "state": "awaiting_approval"}),
        ]) as request:
            tool_names, invoice_result, prepare_result = asyncio.run(exercise())
        self.assertIn("list_invoices", tool_names)
        self.assertIn("commit_payment", tool_names)
        self.assertNotIn("approve_payment", tool_names)
        self.assertEqual(invoice_result, {
            "ok": True, "items": [{"id": "invoice-1", "settled": False}],
        })
        self.assertEqual(prepare_result["data"]["state"], "awaiting_approval")
        calls = request.call_args_list
        self.assertEqual(calls[0].args[0], "GET")
        self.assertEqual(calls[0].args[1], "http://127.0.0.1:8000/api/v1/invoices")
        self.assertEqual(calls[0].kwargs["params"], {"limit": 10})
        self.assertEqual(calls[1].args[0], "POST")
        self.assertEqual(calls[1].kwargs["json"], {
            "invoice_id": "invoice-1", "idempotency_key": "mcp-payment-idempotency-001",
        })

    def test_http_bearer_tokens_are_only_allowed_over_tls_or_loopback(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            SecuraClient("http://secura.example.com", "agent-token")
        with self.assertRaisesRegex(ValueError, "one non-empty bearer token"):
            SecuraClient("http://127.0.0.1:8000", "agent-token\nforged")
        self.assertEqual(
            SecuraClient("https://secura.example.com", "agent-token").base_url,
            "https://secura.example.com",
        )

    def test_identifier_paths_are_encoded_before_becoming_api_routes(self):
        client_api = SecuraClient("http://127.0.0.1:8000", "agent-token")
        server = create_server(client_api)

        async def exercise() -> Any:
            async with Client(server) as client:
                return await client.call_tool("read_invoice", {"invoice_id": "a/b?admin=true"})

        with patch("secura.client.requests.request", return_value=FakeResponse(200, {"id": "safe"})) as request:
            result = asyncio.run(exercise())
        self.assertEqual(request.call_args.args[1],
                         "http://127.0.0.1:8000/api/v1/invoices/a%2Fb%3Fadmin%3Dtrue")
        self.assertTrue(result.structured_content["ok"])


if __name__ == "__main__":
    unittest.main()
