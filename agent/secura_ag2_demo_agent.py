"""Deterministic AG2 runner for the isolated Secura demo environment."""
from __future__ import annotations

import asyncio
import json
import sys

from ag2 import Agent

from agent.secura_agent_runtime import create_client
from integrations.ag2.secura_tools import create_secura_tools


def main() -> int:
    try:
        tools = create_secura_tools(create_client())
        agent = Agent(name="SecuraIsolatedAG2", tools=tools)
        if any("approve" in tool.name or "admin" in tool.name for tool in agent.tools):
            raise RuntimeError("The agent tool catalog contains a forbidden authority.")
        read_tool = next(tool for tool in agent.tools if tool.name == "read_invoice")
        result = asyncio.run(read_tool.model.call(invoice_id="invoice-001"))
        if not isinstance(result, dict) or not result.get("ok"):
            print(json.dumps({"ok": False, "framework": "AG2", "code": "PROTECTED_READ_REJECTED"}))
            return 1
        print(json.dumps({"ok": True, "framework": "AG2", "registered_tools": len(agent.tools),
                          "approval_tool_exposed": False, "result": result}, sort_keys=True))
        return 0
    except Exception:
        print(json.dumps({"ok": False, "framework": "AG2", "code": "AGENT_RUN_FAILED"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
