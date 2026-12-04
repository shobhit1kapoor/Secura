from __future__ import annotations

import asyncio
import unittest
from typing import Any

try:
    from ag2 import Agent
    from integrations.ag2.secura_tools import create_secura_tools
except ModuleNotFoundError as error:
    Agent = None  # type: ignore[assignment,misc]
    create_secura_tools = None  # type: ignore[assignment]
    _OPTIONAL_IMPORT_ERROR = str(error)
else:
    _OPTIONAL_IMPORT_ERROR = ""


class FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str) -> Any:
        def call(*args: Any) -> dict[str, Any]:
            self.calls.append((name, args))
            return {"ok": True, "data": {"operation": name}}

        return call


@unittest.skipIf(Agent is None, f"AG2 adapter dependencies are not installed: {_OPTIONAL_IMPORT_ERROR}")
class SecuraAG2IntegrationTests(unittest.TestCase):
    def test_ag2_agent_receives_secura_tools_without_approval_authority(self) -> None:
        client = FakeClient()
        tools = create_secura_tools(client)  # type: ignore[arg-type]
        agent = Agent(name="SecuraAdapterTest", tools=tools)
        names = [tool.name for tool in agent.tools]
        self.assertEqual(len(names), 9)
        self.assertIn("commit_payment", names)
        self.assertNotIn("approve_payment", names)
        self.assertTrue(all(tool.timeout == 15.0 for tool in agent.tools))
        self.assertTrue(all(tool.schema.function.description for tool in agent.tools))

    def test_framework_registered_tool_executes_through_secura_client(self) -> None:
        client = FakeClient()
        tools = {item.name: item for item in create_secura_tools(client)}  # type: ignore[arg-type]
        result = asyncio.run(tools["prepare_invoice_payment"].model.call(
            invoice_id="invoice-7", idempotency_key="test-idem-ag2",
        ))
        self.assertEqual(result, {"ok": True, "data": {"operation": "prepare_payment"}})
        self.assertEqual(client.calls, [("prepare_payment", ("invoice-7", "idempotency-key-0001"))])


if __name__ == "__main__":
    unittest.main()
