"""Signed, attenuable authority grants and shared hierarchical limit accounting."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from .authz import lock_active_principal
from .audit import append_audit_event
from .errors import Denied
from .models import CapabilityGrant, Principal
from .signing import sign_claims, verify_claims


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _claims(grant: CapabilityGrant) -> dict[str, object]:
    return {
        "schema": "secura.capability.v1",
        "grant_id": grant.id,
        "tenant_id": grant.tenant_id,
        "issuer_id": grant.issuer_id,
        "subject_id": grant.subject_id,
        "parent_id": grant.parent_id,
        "actions": json.loads(grant.actions_json),
        "resources": json.loads(grant.resources_json),
        "budget_unit": grant.budget_unit,
        "limit_minor": grant.limit_minor,
        "expires_at": _utc(grant.expires_at).isoformat(),
        "key_id": grant.key_id,
    }


def verify_grant(grant: CapabilityGrant) -> bool:
    try:
        claims = _claims(grant)
        canonical = _canonical(claims)
        if canonical == grant.claims_json:
            return verify_claims(grant.key_id, canonical.encode(), grant.signature)
        # Grants issued before the budget-unit field was introduced signed the
        # same USD-minor semantics. Their migration default is USD_MINOR, so
        # verify the original canonical bytes without silently rewriting history.
        if grant.budget_unit == "USD_MINOR":
            legacy_claims = dict(claims)
            legacy_claims.pop("budget_unit", None)
            legacy_canonical = _canonical(legacy_claims)
            return legacy_canonical == grant.claims_json and verify_claims(
                grant.key_id, legacy_canonical.encode(), grant.signature,
            )
        return False
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        return False


def issue_root_grant(
    session: Session, *, issuer: Principal, subject: Principal,
    actions: set[str], resources: set[str], limit_minor: int, expires_at: datetime,
    budget_unit: str = "USD_MINOR",
) -> CapabilityGrant:
    issuer = lock_active_principal(session, issuer, {"admin"})
    subject = session.scalar(select(Principal).where(
        Principal.id == subject.id, Principal.tenant_id == issuer.tenant_id,
    ).with_for_update())
    if subject is None or subject.role != "agent" or not subject.active:
        raise Denied("DELEGATION_SUBJECT_INVALID", "Root grants can only target an active agent in the same tenant.")
    grant = _create_grant(
        session, tenant_id=issuer.tenant_id, issuer_id=issuer.id, subject_id=subject.id,
        parent_id=None, actions=actions, resources=resources, limit_minor=limit_minor,
        expires_at=expires_at, budget_unit=budget_unit,
    )
    append_audit_event(
        session, tenant_id=issuer.tenant_id, actor_id=issuer.id,
        event_type="capability.issued", object_ref=grant.id,
        payload={"subject_id": subject.id, "actions": sorted(actions),
                 "resources": sorted(resources), "budget_unit": grant.budget_unit,
                 "limit": grant.limit_minor, "parent_id": None},
    )
    return grant


def delegate_grant(
    session: Session, *, delegator: Principal, parent_id: str, subject_id: str,
    actions: set[str], resources: set[str], limit_minor: int, expires_at: datetime,
) -> CapabilityGrant:
    delegator = lock_active_principal(session, delegator, {"agent"})
    chain = lock_grant_chain(session, tenant_id=delegator.tenant_id, grant_id=parent_id)
    parent = chain[-1]
    now = _database_now(session)
    _validate_chain(chain, now)
    if parent.subject_id != delegator.id:
        raise Denied("DELEGATION_FORBIDDEN", "Only the grant subject may delegate its authority.")
    subject = session.scalar(select(Principal).where(
        Principal.id == subject_id, Principal.tenant_id == delegator.tenant_id,
    ).with_for_update())
    if subject is None or not subject.active or subject.role != "agent":
        raise Denied("DELEGATION_SUBJECT_INVALID", "Delegation must target an active agent in the same tenant.")
    parent_actions = set(json.loads(parent.actions_json))
    parent_resources = set(json.loads(parent.resources_json))
    if not actions or not resources or not actions <= parent_actions:
        raise Denied("DELEGATION_BROADENED", "Child actions must be a non-empty subset of parent authority.")
    if "*" not in parent_resources and not resources <= parent_resources:
        raise Denied("DELEGATION_BROADENED", "Child resources must be a subset of parent authority.")
    if limit_minor <= 0 or parent.spent_minor + parent.delegated_minor + limit_minor > parent.limit_minor:
        raise Denied("BUDGET_EXHAUSTED", "The parent grant has insufficient unreserved authority.")
    if _utc(expires_at) > _utc(parent.expires_at) or _utc(expires_at) <= now:
        raise Denied("DELEGATION_EXPIRY_INVALID", "Child expiry must be in the future and no later than its parent.")
    child = _create_grant(
        session, tenant_id=parent.tenant_id, issuer_id=delegator.id, subject_id=subject.id,
        parent_id=parent.id, actions=actions, resources=resources,
        limit_minor=limit_minor, expires_at=expires_at, budget_unit=parent.budget_unit,
    )
    parent.delegated_minor += limit_minor
    parent.version += 1
    session.flush()
    append_audit_event(
        session, tenant_id=parent.tenant_id, actor_id=delegator.id,
        event_type="capability.delegated", object_ref=child.id,
        payload={"subject_id": subject.id, "parent_id": parent.id,
                 "actions": sorted(actions), "resources": sorted(resources),
                 "budget_unit": child.budget_unit, "limit": child.limit_minor},
    )
    return child


def revoke_grant(session: Session, *, actor: Principal, grant_id: str) -> CapabilityGrant:
    actor = lock_active_principal(session, actor, {"agent", "admin"})
    chain = lock_grant_chain(session, tenant_id=actor.tenant_id, grant_id=grant_id)
    grant = chain[-1]
    if actor.role != "admin" and grant.subject_id != actor.id and grant.issuer_id != actor.id:
        raise Denied("DELEGATION_FORBIDDEN", "Only the grant subject, issuer, or tenant admin may revoke it.")
    if grant.revoked_at is None:
        now = _database_now(session)
        grant.revoked_at = now
        grant.version += 1
        if grant.parent_id:
            parent = chain[-2]
            remaining_reservation = max(0, grant.limit_minor - grant.spent_minor)
            if parent.delegated_minor < remaining_reservation:
                raise Denied("CAPABILITY_LEDGER_INCONSISTENT", "The parent's reserved authority does not match the child grant.")
            parent.delegated_minor -= remaining_reservation
            parent.version += 1
        session.flush()
        append_audit_event(
            session, tenant_id=grant.tenant_id, actor_id=actor.id,
            event_type="capability.revoked", object_ref=grant.id,
            payload={"subject_id": grant.subject_id, "parent_id": grant.parent_id,
                     "released_reservation": max(0, grant.limit_minor - grant.spent_minor)},
        )
    return grant


def lock_grant_chain(
    session: Session, *, tenant_id: str, grant_id: str, key_share: bool = False,
) -> list[CapabilityGrant]:
    """Resolve ancestry and acquire locks in stable ID order to avoid lock cycles.

    Prepare uses key-share locks to acquire the grant FK before the operation
    insert acquires invoice/vendor FKs. This matches the grant-first commit lock
    order without serializing concurrent prepares. Spending and revocation keep
    using exclusive row locks.
    """
    # A root grant has no ancestry to resolve. Lock it directly, saving the
    # discovery SELECT plus the later chain-lock SELECT on the hot path.
    root_query = select(CapabilityGrant).where(
        CapabilityGrant.id == grant_id,
        CapabilityGrant.tenant_id == tenant_id,
        CapabilityGrant.parent_id.is_(None),
    ).with_for_update(read=key_share, key_share=key_share).execution_options(
        populate_existing=True,
    )
    root = session.scalar(root_query)
    if root is not None:
        return [root]

    ids: list[str] = []
    cursor = grant_id
    seen: set[str] = set()
    while cursor:
        if cursor in seen or len(ids) >= 32:
            raise Denied("DELEGATION_CHAIN_INVALID", "The grant ancestry is cyclic or exceeds the depth limit.")
        seen.add(cursor)
        row = session.scalar(select(CapabilityGrant).where(
            CapabilityGrant.id == cursor, CapabilityGrant.tenant_id == tenant_id,
        ))
        if row is None:
            raise Denied("AUTHORITY_REVOKED", "A required capability grant is missing.")
        ids.append(row.id)
        cursor = row.parent_id or ""
    grant_query = select(CapabilityGrant).where(
        CapabilityGrant.tenant_id == tenant_id, CapabilityGrant.id.in_(ids),
    ).order_by(CapabilityGrant.id)
    grant_query = grant_query.with_for_update(read=key_share, key_share=key_share)
    locked_rows = session.scalars(grant_query.execution_options(populate_existing=True)).all()
    by_id = {row.id: row for row in locked_rows}
    chain = [by_id[grant_id]]
    while chain[-1].parent_id:
        parent = by_id.get(chain[-1].parent_id)
        if parent is None:
            raise Denied("AUTHORITY_REVOKED", "A required capability grant is missing.")
        chain.append(parent)
    chain.reverse()
    return chain


def validate_commit_grant(
    session: Session, *, tenant_id: str, grant_id: str | None, principal_id: str,
    action: str, resource_id: str, amount_minor: int,
) -> list[CapabilityGrant]:
    if grant_id is None:
        raise Denied("AUTHORITY_REQUIRED", "A signed capability grant is required for this operation.")
    chain = lock_grant_chain(session, tenant_id=tenant_id, grant_id=grant_id)
    now = _database_now(session)
    _validate_chain(chain, now)
    leaf = chain[-1]
    if leaf.subject_id != principal_id or action not in json.loads(leaf.actions_json):
        raise Denied("AUTHORITY_SCOPE_MISMATCH", "The active grant does not authorize this actor and action.")
    if leaf.budget_unit != "USD_MINOR":
        raise Denied("AUTHORITY_UNIT_MISMATCH", "Payment authority must use the USD minor-unit budget.")
    resources = set(json.loads(leaf.resources_json))
    if "*" not in resources and resource_id not in resources:
        raise Denied("AUTHORITY_SCOPE_MISMATCH", "The active grant does not authorize this protected resource.")
    if leaf.spent_minor + leaf.delegated_minor + amount_minor > leaf.limit_minor:
        raise Denied("BUDGET_EXHAUSTED", "The capability grant has insufficient unreserved authority.")
    for ancestor in chain[:-1]:
        if ancestor.delegated_minor < amount_minor:
            raise Denied("CAPABILITY_LEDGER_INCONSISTENT", "The ancestor reservation cannot cover this spend.")
    return chain


def select_prepare_grant(
    session: Session, *, tenant_id: str, principal_id: str, action: str,
    resource_id: str, amount_minor: int,
) -> CapabilityGrant:
    candidates = session.scalars(select(CapabilityGrant).where(
        CapabilityGrant.tenant_id == tenant_id,
        CapabilityGrant.subject_id == principal_id,
        CapabilityGrant.revoked_at.is_(None),
    ).order_by(CapabilityGrant.expires_at, CapabilityGrant.id)).all()
    now = _database_now(session)
    for candidate in candidates:
        try:
            # Prepare does not reserve spend, so key-share locks permit sibling
            # requests while establishing grant-before-FK lock ordering. Commit
            # reacquires exclusive locks and rechecks capacity before effects.
            chain = lock_grant_chain(
                session, tenant_id=tenant_id, grant_id=candidate.id, key_share=True,
            )
            _validate_chain(chain, now)
            leaf = chain[-1]
            if action not in json.loads(leaf.actions_json):
                continue
            if leaf.budget_unit != "USD_MINOR":
                continue
            resources = set(json.loads(leaf.resources_json))
            if "*" not in resources and resource_id not in resources:
                continue
            if leaf.spent_minor + leaf.delegated_minor + amount_minor > leaf.limit_minor:
                continue
            return leaf
        except Denied:
            continue
    raise Denied("AUTHORITY_REQUIRED", "No active signed grant covers this action, resource, and amount.")


def validate_document_grant(
    session: Session, *, tenant_id: str, grant_id: str,
    principal_id: str, document_id: str, require_capacity: bool,
) -> list[CapabilityGrant]:
    chain = lock_grant_chain(session, tenant_id=tenant_id, grant_id=grant_id)
    _validate_chain(chain, _database_now(session))
    leaf = chain[-1]
    resources = set(json.loads(leaf.resources_json))
    if (leaf.subject_id != principal_id or "document.read" not in json.loads(leaf.actions_json)
            or leaf.budget_unit != "DOCUMENT_READ"
            or ("*" not in resources and document_id not in resources)):
        raise Denied("AUTHORITY_SCOPE_MISMATCH", "The grant does not allow reading this protected document.")
    if require_capacity:
        if leaf.spent_minor + leaf.delegated_minor + 1 > leaf.limit_minor:
            raise Denied("DISCLOSURE_BUDGET_EXHAUSTED", "The document-release budget is exhausted.")
        if any(parent.delegated_minor < 1 for parent in chain[:-1]):
            raise Denied("CAPABILITY_LEDGER_INCONSISTENT", "An ancestor has no remaining reserved disclosure unit.")
    return chain


def validate_document_share_grant(
    session: Session, *, tenant_id: str, grant_id: str,
    principal_id: str, document_id: str, require_capacity: bool,
) -> list[CapabilityGrant]:
    """Validate authority to create or serve a named-recipient document share."""
    chain = lock_grant_chain(session, tenant_id=tenant_id, grant_id=grant_id)
    _validate_chain(chain, _database_now(session))
    leaf = chain[-1]
    resources = set(json.loads(leaf.resources_json))
    if (leaf.subject_id != principal_id or "document.share" not in json.loads(leaf.actions_json)
            or leaf.budget_unit != "DOCUMENT_READ"
            or ("*" not in resources and document_id not in resources)):
        raise Denied("AUTHORITY_SCOPE_MISMATCH", "The grant does not allow sharing this protected document.")
    if require_capacity:
        if leaf.spent_minor + leaf.delegated_minor + 1 > leaf.limit_minor:
            raise Denied("DISCLOSURE_BUDGET_EXHAUSTED", "The document-share budget is exhausted.")
        if any(parent.delegated_minor < 1 for parent in chain[:-1]):
            raise Denied("CAPABILITY_LEDGER_INCONSISTENT", "An ancestor has no remaining reserved document-share unit.")
    return chain


def select_document_grant(
    session: Session, *, tenant_id: str, principal_id: str, document_id: str,
) -> list[CapabilityGrant]:
    candidates = session.scalars(select(CapabilityGrant).where(
        CapabilityGrant.tenant_id == tenant_id,
        CapabilityGrant.subject_id == principal_id,
        CapabilityGrant.revoked_at.is_(None),
        CapabilityGrant.budget_unit == "DOCUMENT_READ",
    ).order_by(CapabilityGrant.expires_at, CapabilityGrant.id)).all()
    exhausted: Denied | None = None
    for candidate in candidates:
        try:
            chain = validate_document_grant(
                session, tenant_id=tenant_id, grant_id=candidate.id,
                principal_id=principal_id, document_id=document_id,
                require_capacity=True,
            )
            return chain
        except Denied as exc:
            if exc.code == "DISCLOSURE_BUDGET_EXHAUSTED":
                exhausted = exc
            continue
    if exhausted is not None:
        raise exhausted
    raise Denied("AUTHORITY_REQUIRED", "No active document-read grant has a remaining release unit for this resource.")


def select_document_share_grant(
    session: Session, *, tenant_id: str, principal_id: str, document_id: str,
) -> list[CapabilityGrant]:
    candidates = session.scalars(select(CapabilityGrant).where(
        CapabilityGrant.tenant_id == tenant_id,
        CapabilityGrant.subject_id == principal_id,
        CapabilityGrant.revoked_at.is_(None),
        CapabilityGrant.budget_unit == "DOCUMENT_READ",
    ).order_by(CapabilityGrant.expires_at, CapabilityGrant.id)).all()
    exhausted: Denied | None = None
    for candidate in candidates:
        try:
            return validate_document_share_grant(
                session, tenant_id=tenant_id, grant_id=candidate.id,
                principal_id=principal_id, document_id=document_id,
                require_capacity=True,
            )
        except Denied as exc:
            if exc.code == "DISCLOSURE_BUDGET_EXHAUSTED":
                exhausted = exc
    if exhausted is not None:
        raise exhausted
    raise Denied("AUTHORITY_REQUIRED", "No active document-share grant has a remaining share unit for this resource.")


def authorize_invoice_read(
    session: Session, *, tenant_id: str, principal_id: str, invoice_id: str,
) -> CapabilityGrant:
    candidates = session.scalars(select(CapabilityGrant).where(
        CapabilityGrant.tenant_id == tenant_id,
        CapabilityGrant.subject_id == principal_id,
        CapabilityGrant.revoked_at.is_(None),
        CapabilityGrant.budget_unit == "USD_MINOR",
    ).order_by(CapabilityGrant.expires_at, CapabilityGrant.id)).all()
    for candidate in candidates:
        try:
            chain = lock_grant_chain(session, tenant_id=tenant_id, grant_id=candidate.id)
            _validate_chain(chain, _database_now(session))
            leaf = chain[-1]
            resources = set(json.loads(leaf.resources_json))
            if (leaf.subject_id == principal_id and "invoice.read" in json.loads(leaf.actions_json)
                    and ("*" in resources or invoice_id in resources)):
                return leaf
        except Denied:
            continue
    raise Denied("AUTHORITY_REQUIRED", "No active capability allows reading this invoice.")


def charge_grant_chain(chain: list[CapabilityGrant], amount_minor: int) -> None:
    for index, grant in enumerate(chain):
        grant.spent_minor += amount_minor
        if index < len(chain) - 1:
            grant.delegated_minor -= amount_minor
        grant.version += 1


def _validate_chain(chain: list[CapabilityGrant], now: datetime) -> None:
    for index, grant in enumerate(chain):
        if grant.revoked_at is not None or _utc(grant.expires_at) <= now or not verify_grant(grant):
            raise Denied("AUTHORITY_REVOKED", "A capability grant is expired, revoked, or invalidly signed.")
        if index and grant.parent_id != chain[index - 1].id:
            raise Denied("DELEGATION_CHAIN_INVALID", "The grant ancestry does not match its signed parent.")
        if index:
            parent = chain[index - 1]
            if grant.subject_id == parent.subject_id:
                raise Denied("DELEGATION_CHAIN_INVALID", "Delegation cannot target the same principal as its parent.")
            if grant.issuer_id != parent.subject_id:
                raise Denied("DELEGATION_CHAIN_INVALID", "The child grant was not issued by its parent subject.")
            if grant.budget_unit != parent.budget_unit:
                raise Denied("DELEGATION_CHAIN_INVALID", "A child grant cannot change its parent's budget unit.")
            if grant.limit_minor > parent.limit_minor:
                raise Denied("DELEGATION_CHAIN_INVALID", "A child grant's limit exceeds its parent grant.")
            if not set(json.loads(grant.actions_json)) <= set(json.loads(parent.actions_json)):
                raise Denied("DELEGATION_CHAIN_INVALID", "A child grant broadens its parent's actions.")
            parent_resources = set(json.loads(parent.resources_json))
            child_resources = set(json.loads(grant.resources_json))
            if "*" not in parent_resources and not child_resources <= parent_resources:
                raise Denied("DELEGATION_CHAIN_INVALID", "A child grant broadens its parent's resources.")
            if _utc(grant.expires_at) > _utc(parent.expires_at):
                raise Denied("DELEGATION_CHAIN_INVALID", "A child grant outlives its parent.")


def _create_grant(
    session: Session, *, tenant_id: str, issuer_id: str, subject_id: str, parent_id: str | None,
    actions: set[str], resources: set[str], limit_minor: int, expires_at: datetime,
    budget_unit: str = "USD_MINOR",
) -> CapabilityGrant:
    if not actions or not resources or limit_minor < 0:
        raise Denied("DELEGATION_INVALID", "A grant requires non-empty scope and a non-negative limit.")
    if budget_unit not in {"USD_MINOR", "DOCUMENT_READ"}:
        raise Denied("DELEGATION_INVALID", "The requested capability budget unit is not supported.")
    grant = CapabilityGrant(
        id=str(uuid4()), tenant_id=tenant_id, issuer_id=issuer_id, subject_id=subject_id,
        parent_id=parent_id, actions_json=_canonical(sorted(actions)),
        resources_json=_canonical(sorted(resources)), budget_unit=budget_unit, limit_minor=limit_minor,
        spent_minor=0, delegated_minor=0, expires_at=_utc(expires_at),
        revoked_at=None, key_id="", claims_json="", signature="",
    )
    # Insert the row in the enclosing transaction before signing so identity,
    # scope, expiry and limit use the exact persisted identifier.
    session.add(grant)
    session.flush()
    from .signing import active_key_id
    grant.key_id = active_key_id()
    grant.claims_json = _canonical(_claims(grant))
    grant.key_id, grant.signature = sign_claims(grant.claims_json.encode())
    session.flush()
    return grant


def _database_now(session: Session) -> datetime:
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        from sqlalchemy import text
        value = session.scalar(text("SELECT clock_timestamp()"))
        return _utc(value)
    return datetime.now(timezone.utc)
