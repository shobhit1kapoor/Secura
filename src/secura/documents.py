"""Capability-gated protected-document projection and signed disclosure receipts."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from .authz import lock_active_principal
from .audit import append_audit_event
from .capabilities import (
    _database_now, charge_grant_chain, select_document_grant,
    select_document_share_grant,
    validate_document_grant, validate_document_share_grant,
)
from .errors import Denied
from .document_teams import lock_document_for_team_access
from .models import (
    CapabilityGrant, DocumentDisclosure, DocumentShare, DocumentShareRead,
    Principal, ProtectedDocument, ProtectedDocumentVersion, now_utc,
)
from .signing import active_key_id, sign_claims, verify_claims


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _validate_projection_value(value: object, *, depth: int = 0) -> bool:
    """Constrain values to a deterministic JSON subset shared by Python and browsers."""
    if depth > 12:
        return False
    if value is None or isinstance(value, (str, bool)):
        return True
    if isinstance(value, int):
        return -(2**53 - 1) <= value <= 2**53 - 1
    if isinstance(value, list):
        return len(value) <= 1000 and all(_validate_projection_value(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        return len(value) <= 1000 and all(
            isinstance(key, str) and len(key) <= 256 and _validate_projection_value(item, depth=depth + 1)
            for key, item in value.items()
        )
    return False


def _document_snapshot(
    *, title: str, classification: str, content: dict[str, object], projection_fields: list[str],
) -> tuple[str, str, str]:
    if not title or len(title) > 200 or not classification or len(classification) > 40:
        raise Denied("DOCUMENT_METADATA_INVALID", "Document title or classification is invalid.")
    if not isinstance(content, dict) or not _validate_projection_value(content):
        raise Denied("DOCUMENT_CONTENT_UNSUPPORTED", "Document content must use bounded deterministic JSON values.")
    if (not isinstance(projection_fields, list) or len(projection_fields) > 128
            or any(not isinstance(field, str) or not field or len(field) > 256 for field in projection_fields)
            or len(set(projection_fields)) != len(projection_fields)):
        raise Denied("DOCUMENT_POLICY_INVALID", "The projection policy must contain unique, bounded field names.")
    content_text = _canonical(content)
    fields_text = _canonical(projection_fields)
    if len(content_text.encode("utf-8")) > 1_048_576:
        raise Denied("DOCUMENT_TOO_LARGE", "The protected document exceeds the 1 MiB preview resource limit.")
    return content_text, fields_text, hashlib.sha256((content_text + "\0" + fields_text).encode("utf-8")).hexdigest()


def _version_payload(version: ProtectedDocumentVersion) -> dict[str, object]:
    return {
        "id": version.id, "document_id": version.document_id,
        "version": version.version, "title": version.title,
        "classification": version.classification,
        "content_digest": version.content_digest,
        "created_by": version.created_by, "created_at": version.created_at.isoformat(),
    }


def _response(version: ProtectedDocumentVersion, disclosure: DocumentDisclosure) -> dict[str, object]:
    return {
        "id": version.document_id,
        "title": version.title,
        "classification": version.classification,
        "document_version": disclosure.document_version,
        "projection": json.loads(disclosure.projection_json),
        "receipt": {
            "id": disclosure.id,
            "key_id": disclosure.key_id,
            "claims": disclosure.claims_json,
            "signature": disclosure.signature,
        },
    }


def create_protected_document(
    session: Session, *, actor: Principal, document_id: str,
    title: str, classification: str, content: dict[str, object],
    projection_fields: list[str],
) -> ProtectedDocument:
    actor = lock_active_principal(session, actor, {"admin"})
    if not document_id or len(document_id) > 100:
        raise Denied("DOCUMENT_ID_INVALID", "The document ID is invalid.")
    if session.scalar(select(ProtectedDocument.id).where(
        ProtectedDocument.id == document_id, ProtectedDocument.tenant_id == actor.tenant_id,
    ).with_for_update()):
        raise Denied("DOCUMENT_ID_CONFLICT", "A document with this ID already exists in the tenant.")
    content_text, fields_text, digest = _document_snapshot(
        title=title, classification=classification, content=content,
        projection_fields=projection_fields,
    )
    document = ProtectedDocument(
        id=document_id, tenant_id=actor.tenant_id, owner_id=actor.id,
        title=title, classification=classification,
        content_json=content_text, projection_fields_json=fields_text,
        version=1, updated_at=now_utc(),
    )
    session.add(document)
    session.flush()
    version = ProtectedDocumentVersion(
        tenant_id=actor.tenant_id, document_id=document.id, version=1,
        title=title, classification=classification, content_json=content_text,
        projection_fields_json=fields_text, content_digest=digest,
        created_by=actor.id, created_at=document.updated_at,
    )
    session.add(version)
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="document.created", object_ref=document.id,
        payload={"version": 1, "content_digest": digest, "classification": classification},
    )
    return document


def create_document_version(
    session: Session, *, actor: Principal, document_id: str,
    expected_version: int, content: dict[str, object], projection_fields: list[str],
    title: str | None = None, classification: str | None = None,
) -> ProtectedDocumentVersion:
    actor = lock_active_principal(session, actor, {"admin", "agent"})
    document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.id == document_id,
        ProtectedDocument.tenant_id == actor.tenant_id,
    ).with_for_update())
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    if actor.role != "admin" and actor.id != document.owner_id:
        raise Denied("DOCUMENT_OWNER_REQUIRED", "Only the document owner may create a new content version.")
    if expected_version != document.version:
        raise Denied("RESOURCE_STALE", "The document changed; reload its current version before updating.")
    next_title = title if title is not None else document.title
    next_classification = classification if classification is not None else document.classification
    content_text, fields_text, digest = _document_snapshot(
        title=next_title, classification=next_classification,
        content=content, projection_fields=projection_fields,
    )
    next_number = document.version + 1
    version = ProtectedDocumentVersion(
        tenant_id=actor.tenant_id, document_id=document.id, version=next_number,
        title=next_title, classification=next_classification,
        content_json=content_text, projection_fields_json=fields_text,
        content_digest=digest, created_by=actor.id, created_at=now_utc(),
    )
    session.add(version)
    document.version = next_number
    document.title = next_title
    document.classification = next_classification
    document.content_json = content_text
    document.projection_fields_json = fields_text
    document.updated_at = version.created_at
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="document.version.created", object_ref=document.id,
        payload={"version": next_number, "content_digest": digest,
                 "classification": next_classification},
    )
    return version


def list_document_versions(
    session: Session, *, actor: Principal, document_id: str,
) -> list[dict[str, object]]:
    document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.id == document_id,
        ProtectedDocument.tenant_id == actor.tenant_id,
    ))
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    if actor.role != "admin" and actor.id != document.owner_id:
        raise Denied("DOCUMENT_OWNER_REQUIRED", "Only the document owner may inspect version history.")
    versions = session.scalars(select(ProtectedDocumentVersion).where(
        ProtectedDocumentVersion.tenant_id == actor.tenant_id,
        ProtectedDocumentVersion.document_id == document.id,
    ).order_by(ProtectedDocumentVersion.version.desc()).limit(100)).all()
    return [_version_payload(row) for row in versions]


def list_accessible_documents(session: Session, *, principal: Principal) -> list[dict[str, object]]:
    if principal.role != "agent":
        return []
    documents = session.scalars(select(ProtectedDocument).where(
        ProtectedDocument.tenant_id == principal.tenant_id,
    ).order_by(ProtectedDocument.title, ProtectedDocument.id).limit(100)).all()
    visible = []
    for document in documents:
        try:
            document = lock_document_for_team_access(
                session, tenant_id=principal.tenant_id, document_id=document.id,
                principal_ids=(principal.id,),
            )
        except Denied:
            continue
        read_chain = None
        share_chain = None
        try:
            read_chain = select_document_grant(
                session, tenant_id=principal.tenant_id,
                principal_id=principal.id, document_id=document.id,
            )
        except Denied:
            pass
        try:
            share_chain = select_document_share_grant(
                session, tenant_id=principal.tenant_id,
                principal_id=principal.id, document_id=document.id,
            )
        except Denied:
            pass
        if read_chain is None and share_chain is None:
            continue
        version = session.scalar(select(ProtectedDocumentVersion).where(
            ProtectedDocumentVersion.tenant_id == document.tenant_id,
            ProtectedDocumentVersion.document_id == document.id,
            ProtectedDocumentVersion.version == document.version,
        ))
        if version is None:
            raise Denied("DOCUMENT_VERSION_MISSING", "The current immutable document version is unavailable.")
        read_leaf = read_chain[-1] if read_chain else None
        share_leaf = share_chain[-1] if share_chain else None
        leaf = read_leaf or share_leaf
        assert leaf is not None
        visible.append({
            "id": document.id,
            "title": version.title,
            "classification": version.classification,
            "version": version.version,
            "capability_id": read_leaf.id if read_leaf else None,
            "share_capability_id": share_leaf.id if share_leaf else None,
            "can_release": read_leaf is not None,
            "can_share": share_leaf is not None,
            "projection_fields": json.loads(version.projection_fields_json),
            "available_releases": max(0, read_leaf.limit_minor - read_leaf.spent_minor - read_leaf.delegated_minor) if read_leaf else 0,
        })
    return visible


def release_document(
    session: Session, *, principal: Principal, document_id: str, idempotency_key: str,
) -> dict[str, object]:
    principal = lock_active_principal(session, principal, {"agent"})
    document = lock_document_for_team_access(
        session, tenant_id=principal.tenant_id, document_id=document_id,
        principal_ids=(principal.id,),
    )

    prior = session.scalar(select(DocumentDisclosure).where(
        DocumentDisclosure.tenant_id == principal.tenant_id,
        DocumentDisclosure.principal_id == principal.id,
        DocumentDisclosure.idempotency_key == idempotency_key,
    ))
    if prior is not None:
        if prior.document_id != document.id:
            raise Denied("IDEMPOTENCY_CONFLICT", "This idempotency key already released a different document.")
        validate_document_grant(
            session, tenant_id=principal.tenant_id, grant_id=prior.capability_id,
            principal_id=principal.id, document_id=document.id, require_capacity=False,
        )
        version = session.scalar(select(ProtectedDocumentVersion).where(
            ProtectedDocumentVersion.tenant_id == principal.tenant_id,
            ProtectedDocumentVersion.document_id == document.id,
            ProtectedDocumentVersion.version == prior.document_version,
        ))
        if version is None:
            raise Denied("DOCUMENT_VERSION_MISSING", "The previously released document version is unavailable.")
        return _response(version, prior)

    chain = select_document_grant(
        session, tenant_id=principal.tenant_id,
        principal_id=principal.id, document_id=document.id,
    )
    version = session.scalar(select(ProtectedDocumentVersion).where(
        ProtectedDocumentVersion.tenant_id == document.tenant_id,
        ProtectedDocumentVersion.document_id == document.id,
        ProtectedDocumentVersion.version == document.version,
    ))
    if version is None:
        raise Denied("DOCUMENT_VERSION_MISSING", "The current immutable document version is unavailable.")
    expected_content_digest = hashlib.sha256(
        (version.content_json + "\0" + version.projection_fields_json).encode("utf-8")
    ).hexdigest()
    if expected_content_digest != version.content_digest:
        raise Denied("DOCUMENT_VERSION_TAMPERED", "The stored immutable document version failed its content digest check.")
    content = json.loads(version.content_json)
    allowed = json.loads(version.projection_fields_json)
    if (not isinstance(content, dict) or not isinstance(allowed, list)
            or any(not isinstance(field, str) for field in allowed)
            or len(allowed) > 128 or len(set(allowed)) != len(allowed)):
        raise Denied("DOCUMENT_POLICY_INVALID", "The protected document's projection policy is invalid.")
    projection = {field: content[field] for field in allowed if field in content}
    if not _validate_projection_value(projection):
        raise Denied("DOCUMENT_PROJECTION_UNSUPPORTED", "The permitted projection uses unsupported or excessive JSON values.")
    projection_text = _canonical(projection)
    if len(projection_text.encode("utf-8")) > 65536:
        raise Denied("DOCUMENT_PROJECTION_TOO_LARGE", "The permitted document projection exceeds the 64 KiB release limit.")
    projection_digest = hashlib.sha256(projection_text.encode("utf-8")).hexdigest()
    disclosure_id = str(uuid4())
    key_id = active_key_id()
    claims = {
        "schema": "secura.disclosure_receipt.v1",
        "disclosure_id": disclosure_id,
        "tenant_id": principal.tenant_id,
        "principal_id": principal.id,
        "document_id": document.id,
        "document_version": version.version,
        "capability_id": chain[-1].id,
        "grant_chain": [grant.id for grant in chain],
        "released_fields": sorted(projection),
        "projection_digest": projection_digest,
        "released_at": datetime.now(timezone.utc).isoformat(),
        "key_id": key_id,
    }
    claims_text = _canonical(claims)
    signed_key_id, signature = sign_claims(claims_text.encode("utf-8"))
    if signed_key_id != key_id:
        raise Denied("SIGNING_KEY_CHANGED", "The active signing key changed during disclosure.")

    charge_grant_chain(chain, 1)
    disclosure = DocumentDisclosure(
        id=disclosure_id,
        tenant_id=principal.tenant_id,
        document_id=document.id,
        principal_id=principal.id,
        capability_id=chain[-1].id,
        idempotency_key=idempotency_key,
        document_version=version.version,
        projection_json=projection_text,
        projection_digest=projection_digest,
        key_id=key_id,
        claims_json=claims_text,
        signature=signature,
    )
    session.add(disclosure)
    session.flush()
    append_audit_event(
        session, tenant_id=principal.tenant_id, actor_id=principal.id,
        event_type="document.disclosed", object_ref=disclosure.id,
        payload={"document_id": document.id, "document_version": version.version,
                 "capability_id": chain[-1].id, "released_fields": sorted(projection),
                 "projection_digest": projection_digest},
    )
    return _response(version, disclosure)


def _share_payload(share: DocumentShare) -> dict[str, object]:
    return {
        "id": share.id, "state": share.state,
        "principal_id": share.principal_id, "recipient_id": share.recipient_id,
        "document_id": share.document_id, "document_version": share.document_version,
        "content_digest": share.content_digest,
        "projection_fields": json.loads(share.projection_fields_json),
        "capability_id": share.capability_id, "effect_digest": share.effect_digest,
        "read_limit": share.read_limit, "read_count": share.read_count,
        "expires_at": _utc(share.expires_at).isoformat(),
        "created_at": _utc(share.created_at).isoformat(),
        "committed_at": _utc(share.committed_at).isoformat() if share.committed_at else None,
        "revoked_at": _utc(share.revoked_at).isoformat() if share.revoked_at else None,
        "receipt": ({"key_id": share.key_id, "claims": share.claims_json,
                     "signature": share.signature} if share.key_id and share.claims_json and share.signature else None),
    }


def _share_effect(
    *, tenant_id: str, principal_id: str, recipient_id: str, document_id: str,
    document_version: int, content_digest: str, projection_fields: list[str],
    capability_id: str, read_limit: int, expires_at: datetime,
) -> dict[str, object]:
    return {
        "schema": "secura.document_share_effect.v1", "tenant_id": tenant_id,
        "principal_id": principal_id, "recipient_id": recipient_id,
        "document_id": document_id, "document_version": document_version,
        "content_digest": content_digest, "projection_fields": projection_fields,
        "capability_id": capability_id, "read_limit": read_limit,
        "expires_at": _utc(expires_at).isoformat(),
    }


def _share_claims(share: DocumentShare) -> dict[str, object]:
    return {
        "schema": "secura.document_share_receipt.v1", "share_id": share.id,
        "tenant_id": share.tenant_id, "principal_id": share.principal_id,
        "recipient_id": share.recipient_id, "document_id": share.document_id,
        "document_version": share.document_version, "content_digest": share.content_digest,
        "projection_fields": json.loads(share.projection_fields_json),
        "capability_id": share.capability_id, "effect_digest": share.effect_digest,
        "read_limit": share.read_limit, "expires_at": _utc(share.expires_at).isoformat(),
        "committed_at": _utc(share.committed_at).isoformat() if share.committed_at else None,
        "key_id": share.key_id,
    }


def _verify_share_receipt(share: DocumentShare) -> bool:
    if not share.key_id or not share.claims_json or not share.signature or not share.committed_at:
        return False
    claims_text = _canonical(_share_claims(share))
    if claims_text != share.claims_json:
        return False
    effect = _share_effect(
        tenant_id=share.tenant_id, principal_id=share.principal_id,
        recipient_id=share.recipient_id, document_id=share.document_id,
        document_version=share.document_version, content_digest=share.content_digest,
        projection_fields=json.loads(share.projection_fields_json),
        capability_id=share.capability_id, read_limit=share.read_limit,
        expires_at=share.expires_at,
    )
    if hashlib.sha256(_canonical(effect).encode("utf-8")).hexdigest() != share.effect_digest:
        return False
    return verify_claims(share.key_id, claims_text.encode("utf-8"), share.signature)


def prepare_document_share(
    session: Session, *, principal: Principal, recipient_id: str,
    document_id: str, document_version: int, projection_fields: list[str],
    capability_id: str, idempotency_key: str, read_limit: int,
    expires_at: datetime,
) -> dict[str, object]:
    principal = lock_active_principal(session, principal, {"agent"})
    if not 16 <= len(idempotency_key) <= 200:
        raise Denied("IDEMPOTENCY_KEY_INVALID", "The share idempotency key must contain 16 to 200 characters.")
    if not 1 <= read_limit <= 1000:
        raise Denied("DOCUMENT_SHARE_LIMIT_INVALID", "A share must permit between 1 and 1000 reads.")
    if (not isinstance(projection_fields, list) or not projection_fields
            or len(projection_fields) > 128
            or any(not isinstance(field, str) or not field for field in projection_fields)
            or len(set(projection_fields)) != len(projection_fields)):
        raise Denied("DOCUMENT_SHARE_FIELDS_INVALID", "A share requires unique, bounded field names.")
    fields = sorted(projection_fields)
    expires_at = expires_at.astimezone(timezone.utc) if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
    recipient = session.scalar(select(Principal).where(
        Principal.id == recipient_id, Principal.tenant_id == principal.tenant_id,
        Principal.role == "agent", Principal.active.is_(True),
    ))
    if recipient is None or recipient.id == principal.id:
        raise Denied("DOCUMENT_SHARE_RECIPIENT_INVALID", "The active recipient was not found in this tenant.")
    document = lock_document_for_team_access(
        session, tenant_id=principal.tenant_id, document_id=document_id,
        principal_ids=(principal.id, recipient.id),
    )
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    prior = session.scalar(select(DocumentShare).where(
        DocumentShare.tenant_id == principal.tenant_id,
        DocumentShare.principal_id == principal.id,
        DocumentShare.idempotency_key == idempotency_key,
    ).with_for_update())
    if prior is not None:
        same_effect = (
            prior.recipient_id == recipient_id and prior.document_id == document_id
            and prior.document_version == document_version
            and json.loads(prior.projection_fields_json) == fields
            and prior.capability_id == capability_id and prior.read_limit == read_limit
            and _utc(prior.expires_at) == expires_at
        )
        if not same_effect:
            raise Denied("IDEMPOTENCY_CONFLICT", "This share idempotency key already identifies a different effect.")
        return _share_payload(prior)
    if document.version != document_version:
        raise Denied("RESOURCE_STALE", "The requested document version is not the current version.")
    version = session.scalar(select(ProtectedDocumentVersion).where(
        ProtectedDocumentVersion.tenant_id == principal.tenant_id,
        ProtectedDocumentVersion.document_id == document.id,
        ProtectedDocumentVersion.version == document_version,
    ))
    if version is None:
        raise Denied("DOCUMENT_VERSION_MISSING", "The requested immutable document version is unavailable.")
    if hashlib.sha256((version.content_json + "\0" + version.projection_fields_json).encode("utf-8")).hexdigest() != version.content_digest:
        raise Denied("DOCUMENT_VERSION_TAMPERED", "The requested document version failed its content digest check.")
    owner_fields = json.loads(version.projection_fields_json)
    if not set(fields) <= set(owner_fields):
        raise Denied("DOCUMENT_SHARE_FIELDS_INVALID", "A share can expose only unique fields allowed by the document owner.")
    chain = validate_document_share_grant(
        session, tenant_id=principal.tenant_id, grant_id=capability_id,
        principal_id=principal.id, document_id=document_id, require_capacity=True,
    )
    now = _database_now(session)
    if expires_at <= _utc(now) or expires_at > _utc(chain[-1].expires_at):
        raise Denied("DOCUMENT_SHARE_EXPIRY_INVALID", "Share expiry must be in the future and no later than its authority grant.")
    effect = _share_effect(
        tenant_id=principal.tenant_id, principal_id=principal.id,
        recipient_id=recipient.id, document_id=document.id,
        document_version=version.version, content_digest=version.content_digest,
        projection_fields=fields, capability_id=capability_id,
        read_limit=read_limit, expires_at=expires_at,
    )
    effect_digest = hashlib.sha256(_canonical(effect).encode("utf-8")).hexdigest()
    share = DocumentShare(
        tenant_id=principal.tenant_id, principal_id=principal.id,
        recipient_id=recipient.id, document_id=document.id,
        document_version=version.version, content_digest=version.content_digest,
        projection_fields_json=_canonical(fields), capability_id=capability_id,
        idempotency_key=idempotency_key, effect_digest=effect_digest,
        state="prepared", read_limit=read_limit, read_count=0,
        expires_at=expires_at, created_at=now,
    )
    session.add(share)
    session.flush()
    append_audit_event(
        session, tenant_id=principal.tenant_id, actor_id=principal.id,
        event_type="document.share.prepared", object_ref=share.id,
        payload={"recipient_id": recipient.id, "document_id": document.id,
                 "document_version": version.version, "effect_digest": effect_digest},
    )
    return _share_payload(share)


def commit_document_share(
    session: Session, *, principal: Principal, share_id: str,
) -> dict[str, object]:
    principal = lock_active_principal(session, principal, {"agent"})
    share_snapshot = session.scalar(select(DocumentShare).where(
        DocumentShare.id == share_id, DocumentShare.tenant_id == principal.tenant_id,
    ))
    if share_snapshot is None or share_snapshot.principal_id != principal.id:
        raise Denied("DOCUMENT_SHARE_NOT_FOUND", "The prepared document share was not found.")
    if share_snapshot.state == "committed":
        if not _verify_share_receipt(share_snapshot):
            raise Denied("DOCUMENT_SHARE_TAMPERED", "The signed share receipt does not match its stored operation.")
        return _share_payload(share_snapshot)
    if share_snapshot.state != "prepared":
        raise Denied("DOCUMENT_SHARE_INACTIVE", "The document share is no longer prepared.")
    now = _database_now(session)
    if _utc(share_snapshot.expires_at) <= _utc(now):
        raise Denied("DOCUMENT_SHARE_EXPIRED", "The prepared share has expired.")
    document = lock_document_for_team_access(
        session, tenant_id=principal.tenant_id, document_id=share_snapshot.document_id,
        principal_ids=(principal.id, share_snapshot.recipient_id),
    )
    share = session.scalar(select(DocumentShare).where(
        DocumentShare.id == share_id, DocumentShare.tenant_id == principal.tenant_id,
    ).with_for_update().execution_options(populate_existing=True))
    if share is None or share.principal_id != principal.id:
        raise Denied("DOCUMENT_SHARE_NOT_FOUND", "The prepared document share was not found.")
    if share.state != "prepared" or share.revoked_at is not None:
        raise Denied("DOCUMENT_SHARE_INACTIVE", "The document share is no longer prepared.")
    if _utc(share.expires_at) <= _utc(now):
        raise Denied("DOCUMENT_SHARE_EXPIRED", "The prepared share has expired.")
    if document is None or document.version != share.document_version:
        raise Denied("RESOURCE_STALE", "The document changed after preparation; prepare a share for its current version.")
    recipient = session.scalar(select(Principal).where(
        Principal.id == share.recipient_id, Principal.tenant_id == share.tenant_id,
    ).with_for_update())
    if recipient is None or not recipient.active or recipient.role != "agent":
        raise Denied("DOCUMENT_SHARE_RECIPIENT_INVALID", "The named recipient is no longer active in this tenant.")
    version = session.scalar(select(ProtectedDocumentVersion).where(
        ProtectedDocumentVersion.tenant_id == share.tenant_id,
        ProtectedDocumentVersion.document_id == share.document_id,
        ProtectedDocumentVersion.version == share.document_version,
    ))
    if (version is None or version.content_digest != share.content_digest
            or hashlib.sha256((version.content_json + "\0" + version.projection_fields_json).encode("utf-8")).hexdigest() != share.content_digest):
        raise Denied("DOCUMENT_VERSION_TAMPERED", "The exact document version prepared for sharing is unavailable or altered.")
    chain = validate_document_share_grant(
        session, tenant_id=share.tenant_id, grant_id=share.capability_id,
        principal_id=principal.id, document_id=share.document_id, require_capacity=True,
    )
    charge_grant_chain(chain, 1)
    share.state = "committed"
    share.committed_at = now
    share.key_id = active_key_id()
    claims_text = _canonical(_share_claims(share))
    signed_key_id, signature = sign_claims(claims_text.encode("utf-8"))
    if signed_key_id != share.key_id:
        raise Denied("SIGNING_KEY_CHANGED", "The active signing key changed during share commit.")
    share.claims_json = claims_text
    share.signature = signature
    session.flush()
    append_audit_event(
        session, tenant_id=share.tenant_id, actor_id=principal.id,
        event_type="document.share.committed", object_ref=share.id,
        payload={"recipient_id": share.recipient_id, "document_id": share.document_id,
                 "document_version": share.document_version, "effect_digest": share.effect_digest,
                 "capability_id": share.capability_id},
    )
    return _share_payload(share)


def read_document_share(
    session: Session, *, recipient: Principal, share_id: str,
    idempotency_key: str,
) -> dict[str, object]:
    recipient = lock_active_principal(session, recipient, {"agent"})
    if not 16 <= len(idempotency_key) <= 200:
        raise Denied("IDEMPOTENCY_KEY_INVALID", "The read idempotency key must contain 16 to 200 characters.")
    share_snapshot = session.scalar(select(DocumentShare).where(
        DocumentShare.id == share_id, DocumentShare.tenant_id == recipient.tenant_id,
    ))
    if share_snapshot is None or share_snapshot.recipient_id != recipient.id:
        raise Denied("DOCUMENT_SHARE_NOT_FOUND", "The document share was not found.")
    document = lock_document_for_team_access(
        session, tenant_id=share_snapshot.tenant_id, document_id=share_snapshot.document_id,
        principal_ids=(recipient.id, share_snapshot.principal_id),
    )
    share = session.scalar(select(DocumentShare).where(
        DocumentShare.id == share_id, DocumentShare.tenant_id == recipient.tenant_id,
    ).with_for_update().execution_options(populate_existing=True))
    if share is None or share.recipient_id != recipient.id:
        raise Denied("DOCUMENT_SHARE_NOT_FOUND", "The document share was not found.")
    now = _database_now(session)
    if share.state != "committed" or share.revoked_at is not None or _utc(share.expires_at) <= _utc(now):
        raise Denied("DOCUMENT_SHARE_INACTIVE", "The document share is revoked, expired, or not committed.")
    if not _verify_share_receipt(share):
        raise Denied("DOCUMENT_SHARE_TAMPERED", "The signed share receipt does not match its stored authority.")
    sharer = session.scalar(select(Principal).where(
        Principal.id == share.principal_id, Principal.tenant_id == share.tenant_id,
    ).with_for_update())
    if sharer is None or not sharer.active:
        raise Denied("AUTHORITY_REVOKED", "The share issuer is no longer active.")
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The shared protected document was not found.")
    share_chain = validate_document_share_grant(
        session, tenant_id=share.tenant_id, grant_id=share.capability_id,
        principal_id=share.principal_id, document_id=share.document_id,
        require_capacity=False,
    )
    version = session.scalar(select(ProtectedDocumentVersion).where(
        ProtectedDocumentVersion.tenant_id == share.tenant_id,
        ProtectedDocumentVersion.document_id == share.document_id,
        ProtectedDocumentVersion.version == share.document_version,
    ))
    if (version is None or version.content_digest != share.content_digest
            or hashlib.sha256((version.content_json + "\0" + version.projection_fields_json).encode("utf-8")).hexdigest() != share.content_digest):
        raise Denied("DOCUMENT_VERSION_TAMPERED", "The shared document version failed its integrity check.")
    prior = session.scalar(select(DocumentShareRead).where(
        DocumentShareRead.tenant_id == recipient.tenant_id,
        DocumentShareRead.share_id == share.id,
        DocumentShareRead.idempotency_key == idempotency_key,
    ))
    if prior is not None:
        return _share_read_payload(share, version, prior, [grant.id for grant in share_chain])
    if share.read_count >= share.read_limit:
        raise Denied("DOCUMENT_SHARE_READ_LIMIT", "The document share has no remaining retrievals.")
    content = json.loads(version.content_json)
    fields = json.loads(share.projection_fields_json)
    if not set(fields) <= set(json.loads(version.projection_fields_json)):
        raise Denied("DOCUMENT_SHARE_POLICY_INVALID", "The share projection exceeds the immutable owner policy.")
    projection = {field: content[field] for field in fields if field in content}
    if not _validate_projection_value(projection):
        raise Denied("DOCUMENT_PROJECTION_UNSUPPORTED", "The shared projection contains unsupported JSON values.")
    projection_text = _canonical(projection)
    if len(projection_text.encode("utf-8")) > 65536:
        raise Denied("DOCUMENT_PROJECTION_TOO_LARGE", "The shared projection exceeds the 64 KiB serving limit.")
    projection_digest = hashlib.sha256(projection_text.encode("utf-8")).hexdigest()
    read_at = _database_now(session)
    read_number = share.read_count + 1
    read_id = str(uuid4())
    key_id = active_key_id()
    claims = {
        "schema": "secura.document_share_read.v1", "read_id": read_id,
        "share_id": share.id, "tenant_id": share.tenant_id,
        "principal_id": recipient.id, "document_id": share.document_id,
        "document_version": share.document_version,
        "content_digest": share.content_digest, "read_number": read_number,
        "grant_chain": [grant.id for grant in share_chain],
        "released_fields": sorted(projection), "projection_digest": projection_digest,
        "read_at": read_at.isoformat(), "key_id": key_id,
    }
    claims_text = _canonical(claims)
    signed_key_id, signature = sign_claims(claims_text.encode("utf-8"))
    if signed_key_id != key_id:
        raise Denied("SIGNING_KEY_CHANGED", "The active signing key changed during shared retrieval.")
    read = DocumentShareRead(
        id=read_id, tenant_id=recipient.tenant_id, share_id=share.id,
        recipient_id=recipient.id, idempotency_key=idempotency_key,
        read_number=read_number, projection_json=projection_text,
        projection_digest=projection_digest, key_id=key_id,
        claims_json=claims_text, signature=signature, read_at=read_at,
    )
    share.read_count = read_number
    session.add(read)
    session.flush()
    append_audit_event(
        session, tenant_id=recipient.tenant_id, actor_id=recipient.id,
        event_type="document.share.read", object_ref=read.id,
        payload={"share_id": share.id, "document_id": share.document_id,
                 "document_version": share.document_version, "read_number": read_number,
                 "projection_digest": projection_digest},
    )
    return _share_read_payload(share, version, read, [grant.id for grant in share_chain])


def _share_read_payload(
    share: DocumentShare, version: ProtectedDocumentVersion, read: DocumentShareRead,
    grant_chain: list[str],
) -> dict[str, object]:
    claims = json.loads(read.claims_json)
    expected = {
        "schema": "secura.document_share_read.v1", "read_id": read.id,
        "share_id": share.id, "tenant_id": read.tenant_id,
        "principal_id": read.recipient_id, "document_id": share.document_id,
        "document_version": share.document_version, "content_digest": share.content_digest,
        "read_number": read.read_number, "grant_chain": grant_chain,
        "released_fields": sorted(json.loads(read.projection_json)),
        "projection_digest": read.projection_digest, "read_at": _utc(read.read_at).isoformat(),
        "key_id": read.key_id,
    }
    if (claims != expected or hashlib.sha256(read.projection_json.encode("utf-8")).hexdigest() != read.projection_digest
            or not verify_claims(read.key_id, read.claims_json.encode("utf-8"), read.signature)):
        raise Denied("DOCUMENT_SHARE_READ_TAMPERED", "The shared retrieval evidence failed its integrity check.")
    return {
        "share_id": share.id, "id": share.document_id,
        "title": version.title, "classification": version.classification,
        "document_version": version.version,
        "projection": json.loads(read.projection_json),
        "share_receipt": {"key_id": share.key_id, "claims": share.claims_json, "signature": share.signature},
        "receipt": {"id": read.id, "key_id": read.key_id,
                    "claims": read.claims_json, "signature": read.signature},
    }


def revoke_document_share(
    session: Session, *, actor: Principal, share_id: str,
) -> dict[str, object]:
    actor = lock_active_principal(session, actor, {"agent", "admin"})
    share = session.scalar(select(DocumentShare).where(
        DocumentShare.id == share_id, DocumentShare.tenant_id == actor.tenant_id,
    ).with_for_update())
    if share is None:
        raise Denied("DOCUMENT_SHARE_NOT_FOUND", "The document share was not found.")
    document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.id == share.document_id,
        ProtectedDocument.tenant_id == actor.tenant_id,
    ))
    if actor.role != "admin" and actor.id not in {share.principal_id, document.owner_id if document else None}:
        raise Denied("DOCUMENT_SHARE_REVOKE_FORBIDDEN", "Only the sharer, document owner, or tenant admin may revoke this share.")
    if share.state != "revoked":
        share.state = "revoked"
        share.revoked_at = _database_now(session)
        session.flush()
        append_audit_event(
            session, tenant_id=actor.tenant_id, actor_id=actor.id,
            event_type="document.share.revoked", object_ref=share.id,
            payload={"recipient_id": share.recipient_id, "document_id": share.document_id,
                     "document_version": share.document_version},
        )
    return _share_payload(share)


def list_document_shares(session: Session, *, actor: Principal) -> list[dict[str, object]]:
    query = select(DocumentShare).where(DocumentShare.tenant_id == actor.tenant_id)
    if actor.role == "admin":
        pass
    else:
        query = query.where((DocumentShare.principal_id == actor.id) | (DocumentShare.recipient_id == actor.id))
    rows = session.scalars(query.order_by(DocumentShare.created_at.desc(), DocumentShare.id).limit(100)).all()
    return [_share_payload(row) for row in rows]
