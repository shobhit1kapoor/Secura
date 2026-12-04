from sqlalchemy import select
from sqlalchemy.orm import Session

from .errors import Denied
from .models import Principal


def lock_active_principal(session: Session, principal: Principal, roles: set[str]) -> Principal:
    """Re-read identity under a shared row lock so revocation races are ordered.

    PostgreSQL FOR SHARE permits independent requests by the same principal to
    proceed concurrently, while conflicting with updates that deactivate the
    identity or change its role. The identity remains stable until this
    operation's transaction commits.
    """
    current = session.scalar(select(Principal).where(
        Principal.id == principal.id,
        Principal.tenant_id == principal.tenant_id,
    ).with_for_update(read=True))
    if current is None or not current.active or current.role not in roles:
        raise Denied("AUTHORITY_REVOKED", "The authenticated identity is no longer active for this action.")
    return current
