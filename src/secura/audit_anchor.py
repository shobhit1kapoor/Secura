"""Operator-held checkpoints for detecting rollback of a signed audit chain."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from typing import Any

from .audit import canonical_json, verify_audit_bundle
from .evidence import verify_export


ANCHOR_SCHEMA = "secura.audit_trust_anchor.v1"


def checkpoint_digest(checkpoint: dict[str, Any]) -> str:
    """Return the stable identifier for one exported signed checkpoint."""
    return hashlib.sha256(canonical_json({
        "claims": checkpoint.get("claims"),
        "signature": checkpoint.get("signature"),
    }).encode("utf-8")).hexdigest()


def _checkpoint_is_trusted(
    checkpoint: dict[str, Any], verification_key: dict[str, Any],
    *, tenant_id: str,
) -> tuple[bool, str]:
    if checkpoint.get("tenant_id") != tenant_id:
        return False, "The checkpoint tenant does not match the trust anchor."
    verified, message = verify_export({
        "id": checkpoint.get("id"),
        "key_id": checkpoint.get("key_id"),
        "claims": checkpoint.get("claims"),
        "signature": checkpoint.get("signature"),
    }, verification_key)
    if not verified:
        return False, f"The checkpoint signature is invalid: {message}"
    try:
        claims = json.loads(checkpoint["claims"])
    except (KeyError, TypeError, json.JSONDecodeError):
        return False, "The checkpoint claims are malformed."
    if (claims.get("schema") != "secura.audit_checkpoint.v1"
            or claims.get("tenant_id") != tenant_id
            or claims.get("sequence") != checkpoint.get("sequence")
            or claims.get("event_digest") != checkpoint.get("event_digest")
            or claims.get("previous_checkpoint_digest") != checkpoint.get("previous_checkpoint_digest")):
        return False, "The signed checkpoint claims do not match the exported checkpoint."
    if not isinstance(checkpoint.get("sequence"), int) or checkpoint["sequence"] < 1:
        return False, "The checkpoint sequence is invalid."
    return True, "The checkpoint signature and claims are valid."


def create_trust_anchor(
    bundle: dict[str, Any], verification_key: dict[str, Any],
) -> dict[str, Any]:
    """Create an external trust anchor only from a complete, verified bundle.

    The public key must come from an operator-controlled trust source, not be
    copied from the bundle being anchored.
    """
    valid, message = verify_audit_bundle(bundle)
    if not valid:
        raise ValueError(f"The audit bundle is invalid: {message}")
    checkpoint = bundle["checkpoint"]
    tenant_id = checkpoint["tenant_id"]
    if verification_key.get("key_id") != checkpoint.get("key_id"):
        raise ValueError("The external trusted key does not match the latest checkpoint signer.")
    trusted, message = _checkpoint_is_trusted(checkpoint, verification_key, tenant_id=tenant_id)
    if not trusted:
        raise ValueError(message)
    return {
        "schema": ANCHOR_SCHEMA,
        "tenant_id": tenant_id,
        "checkpoint": checkpoint,
        "verification_key": verification_key,
        "anchored_at": datetime.now(timezone.utc).isoformat(),
    }


def verify_audit_bundle_against_anchor(
    bundle: dict[str, Any], anchor: dict[str, Any],
    trusted_keys: list[dict[str, Any]] | None = None,
) -> tuple[bool, str]:
    """Verify a bundle is a descendant of a separately retained checkpoint."""
    valid, message = verify_audit_bundle(bundle)
    if not valid:
        return False, message
    if anchor.get("schema") != ANCHOR_SCHEMA:
        return False, "The trust-anchor schema is unsupported."
    tenant_id = anchor.get("tenant_id")
    anchor_checkpoint = anchor.get("checkpoint")
    anchor_key = anchor.get("verification_key")
    if (not isinstance(tenant_id, str) or not isinstance(anchor_checkpoint, dict)
            or not isinstance(anchor_key, dict)):
        return False, "The trust anchor is incomplete."
    trusted, message = _checkpoint_is_trusted(
        anchor_checkpoint, anchor_key, tenant_id=tenant_id,
    )
    if not trusted:
        return False, f"The retained trust anchor is invalid: {message}"

    latest = bundle["checkpoint"]
    if latest.get("tenant_id") != tenant_id:
        return False, "The audit bundle belongs to a different tenant than the trust anchor."
    trusted_by_id = {anchor_key.get("key_id"): anchor_key}
    for key in trusted_keys or []:
        if isinstance(key, dict) and isinstance(key.get("key_id"), str):
            trusted_by_id[key["key_id"]] = key
    latest_key = trusted_by_id.get(latest.get("key_id"))
    if latest_key is None:
        return False, "The latest checkpoint uses a key that is not independently trusted."
    latest_trusted, message = _checkpoint_is_trusted(
        latest, latest_key, tenant_id=tenant_id,
    )
    if not latest_trusted:
        return False, f"The latest checkpoint is not trusted: {message}"

    anchor_sequence = anchor_checkpoint.get("sequence")
    latest_sequence = latest.get("sequence")
    if latest_sequence < anchor_sequence:
        return False, (
            f"Audit rollback detected: bundle ends at sequence {latest_sequence}, "
            f"behind retained sequence {anchor_sequence}."
        )
    checkpoints = bundle.get("checkpoints", [])
    anchor_digest = checkpoint_digest(anchor_checkpoint)
    if not any(
        isinstance(checkpoint, dict)
        and checkpoint.get("sequence") == anchor_sequence
        and checkpoint_digest(checkpoint) == anchor_digest
        for checkpoint in checkpoints
    ):
        return False, "The audit history does not descend from the retained checkpoint (fork or incomplete export)."
    if latest_sequence == anchor_sequence and checkpoint_digest(latest) != anchor_digest:
        return False, "Audit fork detected at the retained checkpoint sequence."
    return True, (
        f"Verified {latest_sequence} audit events; signed history descends from "
        f"retained checkpoint sequence {anchor_sequence}."
    )


def advance_trust_anchor(
    bundle: dict[str, Any], verification_key: dict[str, Any],
    previous_anchor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Advance an external anchor without accepting rollback or a fork."""
    if previous_anchor is not None:
        valid, message = verify_audit_bundle_against_anchor(
            bundle, previous_anchor, trusted_keys=[verification_key],
        )
        if not valid:
            raise ValueError(message)
        previous = previous_anchor["checkpoint"]
        latest = bundle["checkpoint"]
        if latest["sequence"] == previous["sequence"]:
            if checkpoint_digest(latest) != checkpoint_digest(previous):
                raise ValueError("Audit fork detected at the retained checkpoint sequence.")
            return previous_anchor
    return create_trust_anchor(bundle, verification_key)
