"""Expose Secura's protected-resource API as AG2 function tools."""
from __future__ import annotations

from typing import Any

from secura.client import SecuraClient
from integrations.secura_agent_tools import build_secura_functions


def create_secura_tools(client: SecuraClient | None = None) -> list[Any]:
    """Return AG2 tools backed by one dedicated agent credential.

    AG2 remains an optional dependency. The HTTP client also has its own
    bounded request timeout; AG2's outer timeout is set above that bound.
    """
    from ag2 import tool

    functions = build_secura_functions(client or SecuraClient())
    return [
        tool(name=name, description=function.__doc__, timeout=15.0)(function)
        for name, function in functions.items()
    ]
