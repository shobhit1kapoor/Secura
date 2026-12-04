"""Tenant-scoped document teams and live membership enforcement."""
from __future__ import annotations

from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from .authz import lock_active_principal
from .audit import append_audit_event
from .errors import Denied
from .models import (
    DocumentShare, DocumentTeam, DocumentTeamMember, Principal,
    ProtectedDocument, now_utc,
)


def _team(session: Session, tenant_id: str, team_id: str, *, lock: bool = False) -> DocumentTeam:
    query = select(DocumentTeam).where(
        DocumentTeam.tenant_id == tenant_id, DocumentTeam.id == team_id,
        DocumentTeam.active.is_(True),
    )
    if lock:
        query = query.with_for_update()
    row = session.scalar(query)
    if row is None:
        raise Denied("DOCUMENT_TEAM_NOT_FOUND", "The active document team was not found in this tenant.")
    return row


def require_document_team_member(
    session: Session, *, tenant_id: str, team_id: str | None, principal_id: str,
    lock_team: bool = False,
) -> None:
    if team_id is None:
        return
    team = _team(session, tenant_id, team_id, lock=lock_team)
    if team.owner_id == principal_id:
        return
    membership = session.scalar(select(DocumentTeamMember.id).where(
        DocumentTeamMember.tenant_id == tenant_id,
        DocumentTeamMember.team_id == team_id,
        DocumentTeamMember.principal_id == principal_id,
        DocumentTeamMember.active.is_(True),
    ))
    if membership is None:
        raise Denied("DOCUMENT_TEAM_MEMBERSHIP_REQUIRED", "Current membership in the document's team is required.")


def lock_document_for_team_access(
    session: Session, *, tenant_id: str, document_id: str,
    principal_ids: tuple[str, ...],
) -> ProtectedDocument:
    """Serialize team-scoped access before locking the document row.

    Team assignment and membership changes take the team row first. Keeping this
    lock order means a request either finishes before a revocation or observes
    the revocation; share preparation cannot slip through and later be revived.
    """
    document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.tenant_id == tenant_id,
        ProtectedDocument.id == document_id,
    ))
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    observed_team_id = document.team_id
    if observed_team_id is not None:
        _team(session, tenant_id, observed_team_id, lock=True)
    for principal_id in principal_ids:
        require_document_team_member(
            session, tenant_id=tenant_id, team_id=observed_team_id,
            principal_id=principal_id,
        )
    locked = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.tenant_id == tenant_id,
        ProtectedDocument.id == document_id,
    ).with_for_update())
    if locked is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    if locked.team_id != observed_team_id:
        raise Denied("RESOURCE_STALE", "The document team changed during authorization; retry against the current assignment.")
    return locked


def _require_manager(session: Session, actor: Principal, team: DocumentTeam) -> None:
    if actor.role == "admin" or team.owner_id == actor.id:
        return
    member = session.scalar(select(DocumentTeamMember.id).where(
        DocumentTeamMember.tenant_id == actor.tenant_id,
        DocumentTeamMember.team_id == team.id,
        DocumentTeamMember.principal_id == actor.id,
        DocumentTeamMember.role == "manager",
        DocumentTeamMember.active.is_(True),
    ))
    if member is None:
        raise Denied("DOCUMENT_TEAM_MANAGER_REQUIRED", "A team manager or tenant administrator is required.")


def create_document_team(session: Session, *, actor: Principal, name: str) -> dict[str, object]:
    actor = lock_active_principal(session, actor, {"admin"})
    name = name.strip()
    if not name or len(name) > 100:
        raise Denied("DOCUMENT_TEAM_NAME_INVALID", "A team name must contain between 1 and 100 characters.")
    if session.scalar(select(DocumentTeam.id).where(
        DocumentTeam.tenant_id == actor.tenant_id, DocumentTeam.name == name,
    )):
        raise Denied("DOCUMENT_TEAM_NAME_CONFLICT", "A document team with this name already exists.")
    team = DocumentTeam(
        id=str(uuid4()), tenant_id=actor.tenant_id, name=name,
        owner_id=actor.id, active=True, created_at=now_utc(),
    )
    session.add(team)
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="document.team.created", object_ref=team.id,
        payload={"name": team.name},
    )
    return {"id": team.id, "name": team.name, "owner_id": team.owner_id, "active": team.active, "members": []}


def list_document_teams(session: Session, *, actor: Principal) -> list[dict[str, object]]:
    query = select(DocumentTeam).where(
        DocumentTeam.tenant_id == actor.tenant_id, DocumentTeam.active.is_(True),
    )
    if actor.role != "admin":
        team_ids = select(DocumentTeamMember.team_id).where(
            DocumentTeamMember.tenant_id == actor.tenant_id,
            DocumentTeamMember.principal_id == actor.id,
            DocumentTeamMember.active.is_(True),
        )
        query = query.where((DocumentTeam.owner_id == actor.id) | DocumentTeam.id.in_(team_ids))
    teams = session.scalars(query.order_by(DocumentTeam.name, DocumentTeam.id).limit(100)).all()
    result = []
    for team in teams:
        rows = session.execute(
            select(DocumentTeamMember, Principal.name).join(
                Principal, (Principal.id == DocumentTeamMember.principal_id)
                & (Principal.tenant_id == DocumentTeamMember.tenant_id),
            ).where(
                DocumentTeamMember.tenant_id == actor.tenant_id,
                DocumentTeamMember.team_id == team.id,
                DocumentTeamMember.active.is_(True),
                Principal.active.is_(True),
            ).order_by(Principal.name, Principal.id).limit(200)
        ).all()
        result.append({
            "id": team.id, "name": team.name, "owner_id": team.owner_id,
            "active": team.active,
            "members": [{"principal_id": member.principal_id, "name": principal_name,
                         "role": member.role} for member, principal_name in rows],
        })
    return result


def set_document_team_member(
    session: Session, *, actor: Principal, team_id: str,
    principal_id: str, role: str,
) -> dict[str, object]:
    actor = lock_active_principal(session, actor, {"admin", "agent"})
    team = _team(session, actor.tenant_id, team_id, lock=True)
    _require_manager(session, actor, team)
    if role not in {"manager", "member"}:
        raise Denied("DOCUMENT_TEAM_MEMBER_ROLE_INVALID", "Team member role must be manager or member.")
    target = session.scalar(select(Principal).where(
        Principal.tenant_id == actor.tenant_id, Principal.id == principal_id,
        Principal.role == "agent", Principal.active.is_(True),
    ).with_for_update())
    if target is None or target.id == team.owner_id:
        raise Denied("DOCUMENT_TEAM_MEMBER_INVALID", "The target must be a different active agent in this tenant.")
    row = session.scalar(select(DocumentTeamMember).where(
        DocumentTeamMember.tenant_id == actor.tenant_id,
        DocumentTeamMember.team_id == team.id,
        DocumentTeamMember.principal_id == target.id,
    ).with_for_update())
    now = now_utc()
    if row is None:
        row = DocumentTeamMember(
            id=str(uuid4()), tenant_id=actor.tenant_id, team_id=team.id,
            principal_id=target.id, role=role, added_by=actor.id,
            active=True, created_at=now, revoked_at=None,
        )
        session.add(row)
    else:
        row.role = role
        row.added_by = actor.id
        row.active = True
        row.revoked_at = None
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="document.team.member.added", object_ref=team.id,
        payload={"principal_id": target.id, "role": role},
    )
    return {"team_id": team.id, "principal_id": target.id, "name": target.name,
            "role": role, "active": True}


def _revoke_document_shares(session: Session, *, actor: Principal, team_id: str | None,
                            principal_id: str | None = None,
                            document_id: str | None = None) -> int:
    query = select(DocumentShare).join(
        ProtectedDocument,
        (ProtectedDocument.tenant_id == DocumentShare.tenant_id)
        & (ProtectedDocument.id == DocumentShare.document_id),
    ).where(
        DocumentShare.tenant_id == actor.tenant_id,
        DocumentShare.state.in_(["prepared", "committed"]),
    )
    if team_id is not None:
        query = query.where(ProtectedDocument.team_id == team_id)
    if principal_id is not None:
        query = query.where((DocumentShare.principal_id == principal_id) | (DocumentShare.recipient_id == principal_id))
    if document_id is not None:
        query = query.where(DocumentShare.document_id == document_id)
    shares = session.scalars(query.with_for_update(of=DocumentShare)).all()
    now = now_utc()
    for share in shares:
        share.state = "revoked"
        share.revoked_at = now
        append_audit_event(
            session, tenant_id=actor.tenant_id, actor_id=actor.id,
            event_type="document.share.revoked", object_ref=share.id,
            payload={"recipient_id": share.recipient_id, "document_id": share.document_id,
                     "document_version": share.document_version,
                     "reason": "team_membership_or_assignment_changed"},
        )
    return len(shares)


def revoke_document_team_member(
    session: Session, *, actor: Principal, team_id: str, principal_id: str,
) -> dict[str, object]:
    actor = lock_active_principal(session, actor, {"admin", "agent"})
    team = _team(session, actor.tenant_id, team_id, lock=True)
    _require_manager(session, actor, team)
    if principal_id == team.owner_id:
        raise Denied("DOCUMENT_TEAM_OWNER_REQUIRED", "The team owner cannot be removed from their own team.")
    member = session.scalar(select(DocumentTeamMember).where(
        DocumentTeamMember.tenant_id == actor.tenant_id,
        DocumentTeamMember.team_id == team.id,
        DocumentTeamMember.principal_id == principal_id,
    ).with_for_update())
    if member is None:
        raise Denied("DOCUMENT_TEAM_MEMBER_NOT_FOUND", "The team membership was not found.")
    revoked_shares = 0
    if member.active:
        member.active = False
        member.revoked_at = now_utc()
        revoked_shares = _revoke_document_shares(
            session, actor=actor, team_id=team.id, principal_id=principal_id,
        )
        session.flush()
        append_audit_event(
            session, tenant_id=actor.tenant_id, actor_id=actor.id,
            event_type="document.team.member.revoked", object_ref=team.id,
            payload={"principal_id": principal_id, "revoked_shares": revoked_shares},
        )
    return {"team_id": team.id, "principal_id": principal_id,
            "active": False, "revoked_shares": revoked_shares}


def assign_document_team(
    session: Session, *, actor: Principal, document_id: str, team_id: str | None,
) -> dict[str, object]:
    actor = lock_active_principal(session, actor, {"admin", "agent"})
    observed_document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.tenant_id == actor.tenant_id,
        ProtectedDocument.id == document_id,
    ))
    if observed_document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    if actor.role != "admin" and (actor.role != "agent" or actor.id != observed_document.owner_id):
        raise Denied("DOCUMENT_OWNER_REQUIRED", "Only the document owner or tenant admin may assign its team.")
    if team_id is not None and not team_id:
        raise Denied("DOCUMENT_TEAM_NOT_FOUND", "The active document team was not found in this tenant.")
    team_ids = sorted({value for value in (observed_document.team_id, team_id) if value is not None})
    teams = {value: _team(session, actor.tenant_id, value, lock=True) for value in team_ids}
    team = teams.get(team_id) if team_id else None
    if team and actor.role != "admin":
        _require_manager(session, actor, team)
    document = session.scalar(select(ProtectedDocument).where(
        ProtectedDocument.tenant_id == actor.tenant_id,
        ProtectedDocument.id == document_id,
    ).with_for_update())
    if document is None:
        raise Denied("RESOURCE_NOT_FOUND", "The protected document was not found.")
    if document.team_id != observed_document.team_id:
        raise Denied("RESOURCE_STALE", "The document team changed concurrently; reload before changing it again.")
    if document.team_id == team_id:
        return {"document_id": document.id, "team_id": document.team_id, "revoked_shares": 0}
    revoked_shares = _revoke_document_shares(
        session, actor=actor, team_id=None, document_id=document.id,
    )
    previous_team_id = document.team_id
    document.team_id = team_id
    session.flush()
    append_audit_event(
        session, tenant_id=actor.tenant_id, actor_id=actor.id,
        event_type="document.team.assigned", object_ref=document.id,
        payload={"team_id": team_id, "previous_team_id": previous_team_id,
                 "revoked_shares": revoked_shares},
    )
    return {"document_id": document.id, "team_id": team_id,
            "revoked_shares": revoked_shares}
