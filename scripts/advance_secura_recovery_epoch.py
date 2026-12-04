"""Close the local deployment and rotate credentials and authorities after recovery."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
from datetime import datetime, timezone

from sqlalchemy import select

from secura.audit import append_audit_event
from secura.db import SessionLocal
from secura.models import CapabilityGrant, DeploymentState, DocumentShare, Operation, Principal
from secura.recovery_epoch import (
    RecoveryEpochError, database_epoch, read_marker, write_marker,
)


def _write_private_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            temporary.chmod(0o600)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _read_credentials(path: Path, epoch: int) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RecoveryEpochError("The staged recovery credential file is missing or invalid.") from error
    if not isinstance(payload, dict) or payload.get("format") != "secura.recovery_credentials.v1":
        raise RecoveryEpochError("The staged recovery credential file has an unsupported format.")
    if payload.get("epoch") != epoch or not isinstance(payload.get("principals"), list):
        raise RecoveryEpochError("The staged recovery credentials do not match the pending epoch.")
    records = payload["principals"]
    if any(not isinstance(record, dict) or not isinstance(record.get("id"), str)
           or not isinstance(record.get("token_digest"), str) for record in records):
        raise RecoveryEpochError("The staged recovery credential records are malformed.")
    if len({record["id"] for record in records}) != len(records):
        raise RecoveryEpochError("The staged recovery credentials contain duplicate principals.")
    for record in records:
        token = record.get("token")
        if record.get("active"):
            if not isinstance(token, str) or hashlib.sha256(token.encode("utf-8")).hexdigest() != record["token_digest"]:
                raise RecoveryEpochError("An active recovery token does not match its stored digest.")
        elif token is not None:
            raise RecoveryEpochError("Inactive principals must not receive recovery tokens.")
    return payload


def _create_staged_credentials(epoch: int, path: Path) -> dict[str, object]:
    with SessionLocal() as session:
        principals = session.scalars(select(Principal).order_by(Principal.id)).all()
        if not principals:
            raise RecoveryEpochError("Cannot rotate credentials for a deployment without principals.")
        records = []
        for principal in principals:
            token = secrets.token_urlsafe(32) if principal.active else None
            digest_input = token if token is not None else secrets.token_urlsafe(32)
            records.append({
                "id": principal.id,
                "tenant_id": principal.tenant_id,
                "name": principal.name,
                "role": principal.role,
                "active": principal.active,
                "token": token,
                "token_digest": hashlib.sha256(digest_input.encode("utf-8")).hexdigest(),
            })
        if not any(record["active"] and record["role"] == "admin" for record in records):
            raise RecoveryEpochError("Recovery requires at least one active administrator for safe re-enrollment.")
    payload = {
        "format": "secura.recovery_credentials.v1",
        "epoch": epoch,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "principals": records,
        "instructions": "All previous bearer tokens and grants were invalidated. Reissue only the capabilities needed after verifying the restored state.",
    }
    _write_private_json(path, payload)
    return payload


def _verify_credentials_match(session, payload: dict[str, object]) -> None:
    records = {record["id"]: record for record in payload["principals"]}
    principals = session.scalars(select(Principal).order_by(Principal.id)).all()
    if set(records) != {principal.id for principal in principals}:
        raise RecoveryEpochError("The staged recovery principals do not match the database.")
    for principal in principals:
        if principal.token_digest != records[principal.id]["token_digest"]:
            raise RecoveryEpochError("The staged recovery credentials do not match the committed database.")


def _apply_epoch_transition(
    database_epoch_before: int, external_epoch_before: int,
    next_epoch: int, payload: dict[str, object],
) -> dict[str, int]:
    counts = {"principals_rotated": 0, "grants_revoked": 0, "operations_denied": 0, "shares_revoked": 0}
    records = {record["id"]: record for record in payload["principals"]}
    now = datetime.now(timezone.utc)
    with SessionLocal.begin() as session:
        state = session.scalar(select(DeploymentState).where(
            DeploymentState.id == 1,
        ).with_for_update())
        if state is None:
            raise RecoveryEpochError("The database recovery epoch has not been initialized.")
        if state.recovery_epoch != database_epoch_before:
            raise RecoveryEpochError("The database changed during recovery; refusing an ambiguous transition.")

        principals = session.scalars(select(Principal).order_by(Principal.id).with_for_update()).all()
        if {principal.id for principal in principals} != set(records):
            raise RecoveryEpochError("The staged recovery principals do not match the database.")
        for principal in principals:
            principal.token_digest = records[principal.id]["token_digest"]
            counts["principals_rotated"] += 1

        grants = session.scalars(select(CapabilityGrant).order_by(CapabilityGrant.id).with_for_update()).all()
        for grant in grants:
            if grant.revoked_at is None:
                grant.revoked_at = now
                grant.version += 1
                counts["grants_revoked"] += 1
            # A restored shared reservation is not reusable until explicitly reissued.
            grant.delegated_minor = 0

        operations = session.scalars(select(Operation).where(
            Operation.state.in_(("awaiting_approval", "authorized")),
        ).order_by(Operation.id).with_for_update()).all()
        for operation in operations:
            operation.state = "denied"
            operation.decided_at = now
            operation.decided_by = None
            operation.decision_note = "Denied during recovery epoch rotation; prepare a new operation."
            counts["operations_denied"] += 1

        shares = session.scalars(select(DocumentShare).where(
            DocumentShare.state.in_(("prepared", "committed")),
        ).order_by(DocumentShare.id).with_for_update()).all()
        for share in shares:
            share.state = "revoked"
            share.revoked_at = now
            counts["shares_revoked"] += 1

        tenants = sorted({principal.tenant_id for principal in principals})
        for tenant_id in tenants:
            append_audit_event(
                session, tenant_id=tenant_id, actor_id=None,
                event_type="deployment.recovery_epoch_advanced",
                object_ref=f"epoch:{next_epoch}",
                payload={
                    "database_epoch_before": database_epoch_before,
                    "external_epoch_before": external_epoch_before,
                    "recovery_epoch": next_epoch,
                    **counts,
                },
            )
        state.recovery_epoch = next_epoch
        state.updated_at = now
        session.flush()
    return counts


def advance_epoch(marker_path: Path, work_dir: Path) -> dict[str, object]:
    marker = read_marker(marker_path)

    if marker["state"] == "active":
        with SessionLocal() as session:
            stored_epoch = database_epoch(session)
        if stored_epoch > marker["epoch"]:
            raise RecoveryEpochError(
                f"The database epoch ({stored_epoch}) is ahead of the external recovery anchor ({marker['epoch']}); refusing recovery."
            )
        database_epoch_before = stored_epoch
        external_epoch_before = marker["epoch"]
        next_epoch = external_epoch_before + 1
        staged_path = work_dir / f"credentials-epoch-{next_epoch}.json.pending"
        payload = _create_staged_credentials(next_epoch, staged_path)
        write_marker(
            marker_path, epoch=next_epoch, state="pending",
            previous_epoch=external_epoch_before,
            database_epoch_before=database_epoch_before,
        )
        counts = _apply_epoch_transition(
            database_epoch_before, external_epoch_before, next_epoch, payload,
        )
    else:
        next_epoch = marker["epoch"]
        previous_epoch = marker["previous_epoch"]
        database_epoch_before = marker["database_epoch_before"]
        external_epoch_before = previous_epoch
        staged_path = work_dir / f"credentials-epoch-{next_epoch}.json.pending"
        final_path = work_dir / f"credentials-epoch-{next_epoch}.json"
        candidate = staged_path if staged_path.is_file() else final_path
        if not candidate.is_file():
            raise RecoveryEpochError("Pending recovery has no staged credential artifact; remain closed and restore it before retrying.")
        payload = _read_credentials(candidate, next_epoch)
        with SessionLocal() as session:
            stored_epoch = database_epoch(session)
        if stored_epoch == database_epoch_before:
            counts = _apply_epoch_transition(
                database_epoch_before, external_epoch_before, next_epoch, payload,
            )
        elif stored_epoch == next_epoch:
            counts = {"principals_rotated": len(payload["principals"]),
                      "grants_revoked": 0, "operations_denied": 0, "shares_revoked": 0}
            with SessionLocal() as session:
                _verify_credentials_match(session, payload)
        else:
            raise RecoveryEpochError("The pending marker and database epoch do not form a recoverable transition.")

    final_path = work_dir / f"credentials-epoch-{next_epoch}.json"
    if staged_path.exists():
        os.replace(staged_path, final_path)
    if not final_path.is_file():
        raise RecoveryEpochError("The rotated credentials are unavailable; the deployment remains closed.")
    with SessionLocal() as session:
        _verify_credentials_match(session, _read_credentials(final_path, next_epoch))
    write_marker(marker_path, epoch=next_epoch, state="active")
    return {
        "external_epoch_before": external_epoch_before,
        "database_epoch_before": database_epoch_before,
        "recovery_epoch": next_epoch,
        **counts,
        "credential_file": str(final_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-invalidate-all-credentials", action="store_true")
    args = parser.parse_args()
    if not args.confirm_invalidate_all_credentials:
        parser.error("pass --confirm-invalidate-all-credentials to rotate every principal and revoke all grants")
    marker_value = os.getenv("SECURA_DEPLOYMENT_EPOCH_FILE")
    work_value = os.getenv("SECURA_RECOVERY_WORK_DIR")
    if not marker_value or not work_value:
        raise SystemExit("SECURA_DEPLOYMENT_EPOCH_FILE and SECURA_RECOVERY_WORK_DIR are required.")
    try:
        result = advance_epoch(Path(marker_value), Path(work_value))
    except (OSError, ValueError, RecoveryEpochError) as error:
        raise SystemExit(str(error)) from error
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
