"""Retain a trusted Secura audit checkpoint outside the Secura database."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

try:
    from secura.audit_anchor import advance_trust_anchor
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from secura.audit_anchor import advance_trust_anchor


def _read_object(path: Path, label: str) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label.capitalize()} must contain a JSON object.")
    return value


def _read_trusted_key(path: Path) -> dict[str, str]:
    raw = path.read_bytes()
    if len(raw) == 32:
        key_id = hashlib.sha256(raw).hexdigest()[:32]
        if path.stem != key_id:
            raise ValueError("The raw trusted public key filename must match its SHA-256 key ID.")
        return {
            "algorithm": "Ed25519", "key_id": key_id,
            "public_key": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        }
    value = _read_object(path, "trusted key")
    if not all(isinstance(value.get(name), str) for name in ("algorithm", "key_id", "public_key")):
        raise ValueError("Trusted key JSON must contain algorithm, key_id, and public_key strings.")
    return {name: value[name] for name in ("algorithm", "key_id", "public_key")}


def _restrict_permissions(path: Path) -> None:
    if os.name != "nt":
        path.chmod(0o600)
        return
    import subprocess

    username = os.environ.get("USERNAME")
    if not username:
        raise RuntimeError("Cannot determine the current Windows user for trust-anchor ACLs.")
    result = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r",
         f"{username}:(F)", "SYSTEM:(F)"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"Could not restrict trust-anchor ACL: {result.stderr.strip()}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Verified Secura audit export JSON")
    parser.add_argument("--trusted-key", required=True, type=Path,
                        help="Public key JSON provisioned independently of this audit bundle")
    parser.add_argument("--output", required=True, type=Path,
                        help="Anchor file kept outside the Secura database and its backups")
    args = parser.parse_args()
    try:
        bundle = _read_object(args.bundle, "audit bundle")
        trusted_key = _read_trusted_key(args.trusted_key)
        old_anchor = _read_object(args.output, "existing trust anchor") if args.output.exists() else None
        anchor = advance_trust_anchor(bundle, trusted_key, old_anchor)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(f".{args.output.name}.{uuid4().hex}.tmp")
        try:
            temporary.write_text(json.dumps(anchor, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            _restrict_permissions(temporary)
            os.replace(temporary, args.output)
        finally:
            if temporary.exists():
                temporary.unlink()
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"NOT ANCHORED: {exc}", file=sys.stderr)
        return 1
    checkpoint = anchor["checkpoint"]
    print(f"ANCHORED: tenant={anchor['tenant_id']} sequence={checkpoint['sequence']} checkpoint={checkpoint['id']}")
    print(f"Trust anchor stored at {args.output}; keep it outside the Secura database and its backup set.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
