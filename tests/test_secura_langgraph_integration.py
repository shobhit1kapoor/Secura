from __future__ import annotations

import unittest
from typing import Any

try:
    from langchain_core.messages import AIMessage
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode
    from integrations.langgraph.secura_tools import create_secura_tools
except ModuleNotFoundError as error:
    AIMessage = END = START = MessagesState = StateGraph = ToolNode = None  # type: ignore[assignment,misc]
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


@unittest.skipIf(START is None, f"LangGraph adapter dependencies are not installed: {_OPTIONAL_IMPORT_ERROR}")
class SecuraLangGraphIntegrationTests(unittest.TestCase):
    def test_tool_node_executes_secura_call_and_exposes_no_approval_tool(self) -> None:
        client = FakeClient()
        tools = create_secura_tools(client)  # type: ignore[arg-type]
        tool_names = [item.name for item in tools]
        self.assertEqual(len(tool_names), 9)
        self.assertNotIn("approve_payment", tool_names)

        graph = StateGraph(MessagesState)
        graph.add_node("tools", ToolNode(tools))
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        app = graph.compile()
        result = app.invoke({"messages": [AIMessage(content="", tool_calls=[{
            "name": "prepare_invoice_payment",
            "args": {"invoice_id": "invoice-8", "idempotency_key": "test-idem-langgraph"},
            "id": "call-1",
            "type": "tool_call",
        }])]})
        self.assertEqual(client.calls, [(
            "prepare_payment", ("invoice-8", "idempotency-key-0002"),
        )])
        self.assertIn('"ok": true', result["messages"][-1].content)


if __name__ == "__main__":
    unittest.main()
