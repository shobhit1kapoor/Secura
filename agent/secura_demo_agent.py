"""Read-only reference agent for the isolated local Secura Compose profile."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from secura.client import SecuraClient


def main() -> int:
    token_path = Path(os.environ.get("SECURA_AGENT_TOKEN_FILE", ""))
    try:
        token = token_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        print(json.dumps({"ok": False, "code": "AGENT_CREDENTIAL_UNAVAILABLE"}))
        return 2
    if not token or any(character in token for character in "\r\n"):
        print(json.dumps({"ok": False, "code": "AGENT_CREDENTIAL_INVALID"}))
        return 2

    client = SecuraClient(token=token)
    result = client.list_invoices(limit=25)
    if not result.get("ok"):
        print(json.dumps({"ok": False, "code": result.get("code", "SECURA_REQUEST_REJECTED")}))
        return 1

    invoices = result.get("items", [])
    summary = [
        {
            "invoice_id": row.get("id"),
            "amount_minor": row.get("amount_minor"),
            "currency": row.get("currency"),
            "settled": row.get("settled"),
            "reversed": row.get("reversed", False),
        }
        for row in invoices if isinstance(row, dict)
    ]
    print(json.dumps({"ok": True, "agent": "secura-reference-agent", "visible_invoices": summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
