"""Public-key verification of exported Secura grants and execution receipts."""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_export(evidence: dict[str, object], verification_key: dict[str, object]) -> tuple[bool, str]:
    try:
        key_id = evidence["key_id"]
        signature = evidence["signature"]
        claims_text = evidence["claims"]
        public_key_text = verification_key["public_key"]
        if not all(isinstance(value, str) for value in (key_id, signature, claims_text, public_key_text)):
            return False, "Required key, signature, or claims fields are not strings."
        if verification_key.get("algorithm") != "Ed25519" or verification_key.get("key_id") != key_id:
            return False, "The verification key does not identify this evidence's signing key."

        claims = json.loads(claims_text)
        canonical = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        if canonical != claims_text:
            return False, "The signed claims are not in Secura's canonical JSON encoding."
        schema = claims.get("schema")
        identifier = (
            claims.get("grant_id") if schema == "secura.capability.v1"
            else claims.get("receipt_id") if schema == "secura.execution_receipt.v1"
            else claims.get("disclosure_id") if schema == "secura.disclosure_receipt.v1"
            else claims.get("share_id") if schema == "secura.document_share_receipt.v1"
            else claims.get("read_id") if schema == "secura.document_share_read.v1"
            else claims.get("checkpoint_id") if schema == "secura.audit_checkpoint.v1"
            else None
        )
        if identifier != evidence.get("id") or claims.get("key_id") != key_id:
            return False, "The signed claims do not match the exported capability or receipt."

        public_raw = base64.urlsafe_b64decode(public_key_text + "=" * (-len(public_key_text) % 4))
        if len(public_raw) != 32 or hashlib.sha256(public_raw).hexdigest()[:32] != key_id:
            return False, "The public key fingerprint does not match the claimed key ID."
        signature_raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature_raw, claims_text.encode("utf-8"))
        return True, "The Ed25519 signature and signed fields are valid."
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return False, f"Malformed export: {exc}"
    except Exception:
        return False, "The Ed25519 signature is invalid."
