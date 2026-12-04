"""Expose Secura's protected-resource API as LangChain/LangGraph tools."""
from __future__ import annotations

from typing import Any

from secura.client import SecuraClient
from integrations.secura_agent_tools import build_secura_functions


def create_secura_tools(client: SecuraClient | None = None) -> list[Any]:
    """Return BaseTool objects usable in LangGraph ToolNode or an agent.

    LangGraph is an optional dependency; every invocation still goes through
    Secura's authenticated API and trusted authorization kernel.
    """
    from langchain_core.tools import tool

    functions = build_secura_functions(client or SecuraClient())
    return [
        tool(name, description=function.__doc__)(function)
        for name, function in functions.items()
    ]
