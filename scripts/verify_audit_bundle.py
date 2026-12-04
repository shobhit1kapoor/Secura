"""Verify a complete Secura audit-event chain and signed checkpoint offline."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

try:
    from secura.audit_anchor import verify_audit_bundle_against_anchor
    from secura.audit import verify_audit_bundle
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from secura.audit_anchor import verify_audit_bundle_against_anchor
    from secura.audit import verify_audit_bundle


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="JSON export with events, checkpoint, and verification_key")
    parser.add_argument("--trusted-anchor", type=Path, help="Operator-retained checkpoint JSON stored outside the Secura database")
    parser.add_argument("--trusted-key", action="append", type=Path, default=[], help="Independently trusted public key JSON; repeat after a separately approved key rotation")
    args = parser.parse_args()
    try:
        bundle = json.loads(args.bundle.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"INVALID: cannot read audit bundle: {exc}", file=sys.stderr)
        return 2
    if not isinstance(bundle, dict):
        print("INVALID: the audit bundle must be a JSON object.", file=sys.stderr)
        return 2
    trusted_keys = []
    for key_path in args.trusted_key:
        try:
            raw_key = key_path.read_bytes()
            if len(raw_key) == 32:
                key_id = hashlib.sha256(raw_key).hexdigest()[:32]
                if key_path.stem != key_id:
                    raise ValueError("raw public-key filename does not match its SHA-256 key ID")
                key_record = {
                    "algorithm": "Ed25519", "key_id": key_id,
                    "public_key": base64.urlsafe_b64encode(raw_key).decode().rstrip("="),
                }
            else:
                key_record = json.loads(raw_key.decode("utf-8-sig"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            print(f"INVALID: cannot read trusted key {key_path}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(key_record, dict):
            print(f"INVALID: trusted key {key_path} must contain a JSON object.", file=sys.stderr)
            return 2
        trusted_keys.append(key_record)
    if args.trusted_anchor:
        try:
            anchor = json.loads(args.trusted_anchor.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"INVALID: cannot read trusted anchor: {exc}", file=sys.stderr)
            return 2
        if not isinstance(anchor, dict):
            print("INVALID: the trusted anchor must contain a JSON object.", file=sys.stderr)
            return 2
        valid, message = verify_audit_bundle_against_anchor(bundle, anchor, trusted_keys)
    else:
        valid, message = verify_audit_bundle(bundle)
    if not valid:
        print(f"INVALID: {message}")
        return 1
    print(f"VERIFIED: {message}")
    if not args.trusted_anchor:
        print("The checkpoint proves this event-chain prefix only if its public key and latest checkpoint are anchored outside the Secura database.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
