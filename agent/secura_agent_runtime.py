"""Credential loading shared by isolated Secura reference agents."""
from __future__ import annotations

import os
from pathlib import Path

from secura.client import SecuraClient


def create_client() -> SecuraClient:
    credential_path = os.environ.get("SECURA_AGENT_TOKEN_FILE")
    if not credential_path:
        raise RuntimeError("Agent credential file is not configured.")
    try:
        token = Path(credential_path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("Agent credential is unavailable.") from exc
    if not token or any(character in token for character in "\r\n"):
        raise RuntimeError("Agent credential is invalid.")
    return SecuraClient(token=token)
