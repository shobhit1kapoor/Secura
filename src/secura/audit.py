"""Tamper-evident tenant event chain and independently verifiable checkpoints."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from .errors import Denied
from .models import AuditEvent, AuditHead, EvidenceCheckpoint
from .signing import active_key_id, sign_claims

ZERO_DIGEST = "0" * 64


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _stable_audit_value(value: object, *, depth: int = 0) -> bool:
    if depth > 12:
        return False
    if value is None or isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return -(2**53 - 1) <= value <= 2**53 - 1
    if isinstance(value, list):
        return len(value) <= 1000 and all(_stable_audit_value(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        return len(value) <= 1000 and all(
            isinstance(key, str) and len(key) <= 256 and _stable_audit_value(item, depth=depth + 1)
            for key, item in value.items()
        )
    return False


def append_audit_event(
    session: Session, *, tenant_id: str, actor_id: str | None,
    event_type: str, object_ref: str, payload: dict[str, object],
) -> AuditEvent:
    if not event_type or len(event_type) > 80 or not object_ref or len(object_ref) > 200:
        raise Denied("AUDIT_EVENT_INVALID", "The audit event type or object reference is invalid.")
    if not _stable_audit_value(payload):
        raise Denied("AUDIT_EVENT_INVALID", "The audit payload must use bounded, deterministic JSON values.")
    payload_text = canonical_json(payload)
    if len(payload_text.encode("utf-8")) > 8192:
        raise Denied("AUDIT_EVENT_TOO_LARGE", "The audit event payload exceeds 8 KiB.")

    if session.bind is not None and session.bind.dialect.name == "postgresql":
        session.execute(pg_insert(AuditHead).values(tenant_id=tenant_id).on_conflict_do_nothing(
            index_elements=["tenant_id"],
        ))
    elif session.get(AuditHead, tenant_id) is None:
        session.add(AuditHead(tenant_id=tenant_id, sequence=0, last_digest=ZERO_DIGEST))
        session.flush()

    head = session.scalar(select(AuditHead).where(
        AuditHead.tenant_id == tenant_id,
    ).with_for_update())
    if head is None:
        raise Denied("AUDIT_HEAD_MISSING", "The tenant audit-chain head could not be initialized.")
    sequence = head.sequence + 1
    occurred_at = session.scalar(text("SELECT clock_timestamp()")) if session.bind and session.bind.dialect.name == "postgresql" else datetime.now(timezone.utc)
    event_id = str(uuid4())
    record = {
        "schema": "secura.audit_event.v1",
        "id": event_id,
        "tenant_id": tenant_id,
        "sequence": sequence,
        "actor_id": actor_id,
        "event_type": event_type,
        "object_ref": object_ref,
        "payload": payload,
        "occurred_at": occurred_at.astimezone(timezone.utc).isoformat(),
        "previous_digest": head.last_digest,
    }
    digest = hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()
    event = AuditEvent(
        id=event_id, tenant_id=tenant_id, sequence=sequence, actor_id=actor_id,
        event_type=event_type, object_ref=object_ref, payload_json=payload_text,
        occurred_at=occurred_at, previous_digest=head.last_digest, event_digest=digest,
    )
    session.add(event)
    head.sequence = sequence
    head.last_digest = digest
    head.version += 1
    session.flush()
    return event


def create_checkpoint(session: Session, *, tenant_id: str, actor_id: str) -> EvidenceCheckpoint:
    head = session.scalar(select(AuditHead).where(
        AuditHead.tenant_id == tenant_id,
    ).with_for_update())
    if head is None or head.sequence == 0:
        raise Denied("AUDIT_EMPTY", "This tenant has no protected state transitions to checkpoint.")
    prior = session.scalar(select(EvidenceCheckpoint).where(
        EvidenceCheckpoint.tenant_id == tenant_id,
    ).order_by(EvidenceCheckpoint.sequence.desc()).limit(1))
    if prior is not None and prior.sequence == head.sequence:
        raise Denied("CHECKPOINT_UNCHANGED", "The latest audit event is already covered by a signed checkpoint.")

    checkpoint_id = str(uuid4())
    append_audit_event(
        session, tenant_id=tenant_id, actor_id=actor_id,
        event_type="audit.checkpoint.created", object_ref=checkpoint_id,
        payload={"previous_checkpoint_id": prior.id if prior else None,
                 "previous_checkpoint_sequence": prior.sequence if prior else 0},
    )
    key_id = active_key_id()
    created_at = datetime.now(timezone.utc)
    prior_digest = None
    if prior is not None:
        prior_digest = hashlib.sha256(canonical_json({
            "claims": prior.claims_json, "signature": prior.signature,
        }).encode("utf-8")).hexdigest()
    claims = {
        "schema": "secura.audit_checkpoint.v1",
        "checkpoint_id": checkpoint_id,
        "tenant_id": tenant_id,
        "sequence": head.sequence,
        "event_digest": head.last_digest,
        "previous_checkpoint_digest": prior_digest,
        "created_by": actor_id,
        "created_at": created_at.isoformat(),
        "key_id": key_id,
    }
    claims_text = canonical_json(claims)
    signed_key_id, signature = sign_claims(claims_text.encode("utf-8"))
    if signed_key_id != key_id:
        raise Denied("SIGNING_KEY_CHANGED", "The active signing key changed during checkpoint creation.")
    checkpoint = EvidenceCheckpoint(
        id=checkpoint_id, tenant_id=tenant_id, sequence=head.sequence,
        event_digest=head.last_digest, previous_checkpoint_digest=prior_digest,
        key_id=key_id, claims_json=claims_text, signature=signature,
        created_at=created_at,
    )
    session.add(checkpoint)
    session.flush()
    return checkpoint


def event_export(event: AuditEvent) -> dict[str, object]:
    return {
        "id": event.id, "tenant_id": event.tenant_id, "sequence": event.sequence,
        "actor_id": event.actor_id, "event_type": event.event_type,
        "object_ref": event.object_ref, "payload": json.loads(event.payload_json),
        "occurred_at": _utc(event.occurred_at).isoformat(),
        "previous_digest": event.previous_digest, "event_digest": event.event_digest,
    }


def checkpoint_export(checkpoint: EvidenceCheckpoint) -> dict[str, object]:
    return {
        "id": checkpoint.id, "tenant_id": checkpoint.tenant_id,
        "sequence": checkpoint.sequence, "event_digest": checkpoint.event_digest,
        "previous_checkpoint_digest": checkpoint.previous_checkpoint_digest,
        "key_id": checkpoint.key_id, "claims": checkpoint.claims_json,
        "signature": checkpoint.signature,
    }


def verify_audit_bundle(bundle: dict[str, object]) -> tuple[bool, str]:
    """Verify an exported complete chain and its signed final checkpoint."""
    try:
        events = bundle["events"]
        checkpoint = bundle["checkpoint"]
        key = bundle["verification_key"]
        checkpoints = bundle.get("checkpoints", [checkpoint])
        keys = bundle.get("verification_keys", [key])
        if (not isinstance(events, list) or not isinstance(checkpoint, dict)
                or not isinstance(checkpoints, list) or not isinstance(keys, list)):
            return False, "The audit export must contain events, checkpoints, and public verification keys."
        key_by_id = {record.get("key_id"): record for record in keys if isinstance(record, dict)}
        if isinstance(key, dict):
            key_by_id.setdefault(key.get("key_id"), key)
        if not events:
            return False, "The audit event chain is empty."
        first = events[0]
        if not isinstance(first, dict) or first.get("sequence") != 1 or first.get("previous_digest") != ZERO_DIGEST:
            return False, "A complete chain must begin at sequence 1 and the zero digest."
        previous = ZERO_DIGEST
        tenant_id = first.get("tenant_id")
        for expected_sequence, event in enumerate(events, start=1):
            if not isinstance(event, dict):
                return False, "An event is malformed."
            if event.get("sequence") != expected_sequence or event.get("tenant_id") != tenant_id or event.get("previous_digest") != previous:
                return False, f"Event continuity failed at sequence {expected_sequence}."
            occurred_at = event.get("occurred_at")
            record = {
                "schema": "secura.audit_event.v1", "id": event["id"],
                "tenant_id": tenant_id, "sequence": expected_sequence,
                "actor_id": event.get("actor_id"), "event_type": event["event_type"],
                "object_ref": event["object_ref"], "payload": event["payload"],
                "occurred_at": occurred_at, "previous_digest": previous,
            }
            expected = hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()
            if event.get("event_digest") != expected:
                return False, f"Event digest failed at sequence {expected_sequence}."
            previous = expected

        if not checkpoints or checkpoints[-1].get("id") != checkpoint.get("id"):
            return False, "The checkpoint chain does not end at the exported checkpoint."
        prior_checkpoint_digest = None
        last_sequence = 0
        from .evidence import verify_export
        for exported in checkpoints:
            if not isinstance(exported, dict):
                return False, "A checkpoint is malformed."
            sequence = exported.get("sequence")
            if (exported.get("tenant_id") != tenant_id or not isinstance(sequence, int)
                    or sequence <= last_sequence or sequence > len(events)):
                return False, "Checkpoint sequence or tenant continuity is invalid."
            if exported.get("event_digest") != events[sequence - 1].get("event_digest"):
                return False, "A checkpoint does not match its event-chain prefix."
            if exported.get("previous_checkpoint_digest") != prior_checkpoint_digest:
                return False, "Checkpoint predecessor continuity is invalid."
            claims_text = exported.get("claims")
            if not isinstance(claims_text, str):
                return False, "The checkpoint claims are malformed."
            claims = json.loads(claims_text)
            if (canonical_json(claims) != claims_text
                    or claims.get("schema") != "secura.audit_checkpoint.v1"
                    or claims.get("checkpoint_id") != exported.get("id")
                    or claims.get("tenant_id") != tenant_id
                    or claims.get("sequence") != sequence
                    or claims.get("event_digest") != exported.get("event_digest")
                    or claims.get("previous_checkpoint_digest") != prior_checkpoint_digest
                    or claims.get("key_id") != exported.get("key_id")):
                return False, "The signed checkpoint claims do not match its chain prefix."
            verification_key = key_by_id.get(exported.get("key_id"))
            if verification_key is None:
                return False, "A checkpoint signing key is missing from the verification-key bundle."
            verified, message = verify_export({
                "id": exported["id"], "key_id": exported["key_id"],
                "claims": claims_text, "signature": exported["signature"],
            }, verification_key)
            if not verified:
                return False, f"Checkpoint signature verification failed: {message}"
            prior_checkpoint_digest = hashlib.sha256(canonical_json({
                "claims": claims_text, "signature": exported["signature"],
            }).encode("utf-8")).hexdigest()
            last_sequence = sequence
        if (checkpoint.get("sequence") != len(events) or checkpoint.get("event_digest") != previous):
            return False, "The latest checkpoint does not identify the exported chain tip."
        return True, f"Verified {len(events)} chained events through signed checkpoint {checkpoint['id']}."
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return False, f"Malformed audit export: {exc}"
