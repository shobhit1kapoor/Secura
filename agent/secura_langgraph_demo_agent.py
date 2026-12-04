"""Deterministic LangGraph ToolNode runner for the isolated Secura demo."""
from __future__ import annotations

import json
import sys

from langchain_core.messages import AIMessage
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from agent.secura_agent_runtime import create_client
from integrations.langgraph.secura_tools import create_secura_tools


def main() -> int:
    try:
        tools = create_secura_tools(create_client())
        if any("approve" in tool.name or "admin" in tool.name for tool in tools):
            raise RuntimeError("The agent tool catalog contains a forbidden authority.")
        graph = StateGraph(MessagesState)
        graph.add_node("tools", ToolNode(tools))
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        app = graph.compile()
        result = app.invoke({"messages": [AIMessage(content="", tool_calls=[{
            "name": "read_invoice",
            "args": {"invoice_id": "invoice-001"},
            "id": "secura-demo-read-invoice",
            "type": "tool_call",
        }])]})
        content = result["messages"][-1].content
        decoded = json.loads(content) if isinstance(content, str) else content
        if not isinstance(decoded, dict) or not decoded.get("ok"):
            print(json.dumps({"ok": False, "framework": "LangGraph", "code": "PROTECTED_READ_REJECTED"}))
            return 1
        print(json.dumps({"ok": True, "framework": "LangGraph", "registered_tools": len(tools),
                          "approval_tool_exposed": False, "result": decoded}, sort_keys=True))
        return 0
    except Exception:
        print(json.dumps({"ok": False, "framework": "LangGraph", "code": "AGENT_RUN_FAILED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
