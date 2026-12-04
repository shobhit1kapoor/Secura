"""Verify a grant or receipt export using only a public verification key."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from secura.evidence import verify_export
except ModuleNotFoundError:
    # Allow direct execution from an unpacked source tree without pip-installing it.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from secura.evidence import verify_export


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="JSON grant or receipt export")
    parser.add_argument("verification_key", type=Path, help="JSON response from GET /api/v1/capabilities/verification-key")
    args = parser.parse_args()
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8-sig"))
        key = json.loads(args.verification_key.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"INVALID: cannot read JSON input: {exc}", file=sys.stderr)
        return 2
    # PowerShell's ConvertTo-Json preserves a single pipeline result as an array.
    if isinstance(evidence, list) and len(evidence) == 1:
        evidence = evidence[0]
    if not isinstance(evidence, dict) or not isinstance(key, dict):
        print("INVALID: evidence and verification-key inputs must be JSON objects.", file=sys.stderr)
        return 2
    valid, message = verify_export(evidence, key)
    if not valid:
        print(f"INVALID: {message}")
        return 1
    print(f"VERIFIED: {message}")
    print("A valid signature proves signed-claim integrity. For capabilities, consult the live authority service for expiry, revocation, and remaining budget.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
