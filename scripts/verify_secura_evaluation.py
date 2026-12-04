"""Verify a retained Secura evaluation report with an independently trusted public key."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from secura.signing import verify_claims_with_public_key


def canonical(value: dict[str, object]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--signature", type=Path)
    parser.add_argument("--trusted-key", type=Path, required=True,
                        help="Trusted raw 32-byte Ed25519 public key (.pub) from the Secura verification-key registry")
    args = parser.parse_args()

    report_path = args.report.resolve()
    signature_path = args.signature.resolve() if args.signature else report_path.with_suffix(".sig.json")
    try:
        report_bytes = report_path.read_bytes()
        report = json.loads(report_bytes)
        signature = json.loads(signature_path.read_text(encoding="utf-8"))
        public_key = args.trusted_key.read_bytes()
    except (OSError, json.JSONDecodeError) as exc:
        parser.error(f"could not read report, signature, or trusted key: {exc}")

    if signature.get("schema") != "secura.evaluation.signature.v1":
        parser.error("unsupported signature envelope")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{32}", key_id):
        parser.error("invalid signing key ID")
    if args.trusted_key.stem != key_id:
        parser.error("trusted public-key filename does not match the report key ID")

    claims = {
        "schema": "secura.evaluation.signed-report.v1",
        "report_name": report_path.name,
        "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
        "run_id": report.get("run_id"),
        "source_sha256": report.get("source_fingerprint", {}).get("sha256"),
    }
    if signature.get("claims") != claims:
        parser.error("signature envelope does not match the report bytes and metadata")
    if not verify_claims_with_public_key(
        key_id, canonical(claims), signature.get("signature", ""), public_key,
    ):
        parser.error("Ed25519 signature verification failed")

    print(json.dumps({
        "status": "verified", "run_id": claims["run_id"],
        "report_sha256": claims["report_sha256"], "source_sha256": claims["source_sha256"],
        "key_id": key_id,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
