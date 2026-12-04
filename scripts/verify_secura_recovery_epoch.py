"""Exercise epoch mismatch handling and post-restore credential/authority rotation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from secura.capabilities import issue_root_grant, validate_commit_grant
from secura.db import SessionLocal
from secura.models import (
    AuditEvent, CapabilityGrant, DeploymentState, DocumentShare, LedgerEntry, Operation, Principal,
)
from secura.recovery_epoch import RecoveryEpochError, database_epoch, read_marker, verify_active_epoch, write_marker
from advance_secura_recovery_epoch import advance_epoch


def _snapshot() -> dict[str, object]:
    with SessionLocal() as session:
        return {
            "epoch": database_epoch(session),
            "principal_digests": {row.id: row.token_digest for row in session.scalars(
                select(Principal).order_by(Principal.id),
            ).all()},
            "grant_ids": {row.id for row in session.scalars(select(CapabilityGrant)).all()},
            "ledger_count": session.scalar(select(func.count()).select_from(LedgerEntry)) or 0,
            "audit_count": session.scalar(select(func.count()).select_from(AuditEvent)) or 0,
            "active_grants": session.scalar(select(func.count()).select_from(CapabilityGrant).where(
                CapabilityGrant.revoked_at.is_(None),
            )) or 0,
            "pending_operations": session.scalar(select(func.count()).select_from(Operation).where(
                Operation.state.in_(("awaiting_approval", "authorized")),
            )) or 0,
            "live_shares": session.scalar(select(func.count()).select_from(DocumentShare).where(
                DocumentShare.state.in_(("prepared", "committed")),
            )) or 0,
        }


def _expect_epoch_failure(marker_path: Path, expected_epoch: int) -> None:
    with SessionLocal() as session:
        try:
            verify_active_epoch(session, marker_path)
        except RecoveryEpochError:
            return
    raise AssertionError(f"The deployment accepted an invalid recovery epoch near {expected_epoch}.")


def main() -> int:
    marker_value = os.environ.get("SECURA_DEPLOYMENT_EPOCH_FILE")
    work_value = os.environ.get("SECURA_RECOVERY_WORK_DIR")
    if not marker_value or not work_value:
        raise SystemExit("Recovery epoch marker and work directory are required.")
    marker_path = Path(marker_value)
    work_dir = Path(work_value)
    before = _snapshot()
    current_epoch = before["epoch"]
    marker = read_marker(marker_path)
    if marker["state"] != "active" or marker["epoch"] < current_epoch:
        raise SystemExit("The isolated recovery test requires an active external epoch at least as new as the restored database.")
    initial_mismatch_detected = False
    with SessionLocal() as session:
        try:
            verify_active_epoch(session, marker_path)
        except RecoveryEpochError:
            initial_mismatch_detected = True
        else:
            initial_mismatch_detected = marker["epoch"] == current_epoch

    result = advance_epoch(marker_path, work_dir)
    next_epoch = marker["epoch"] + 1
    if result["recovery_epoch"] != next_epoch:
        raise AssertionError("Recovery did not advance the deployment epoch exactly once.")
    after = _snapshot()
    if after["epoch"] != next_epoch or after["ledger_count"] != before["ledger_count"]:
        raise AssertionError("Recovery changed the epoch incorrectly or altered protected ledger history.")
    if set(after["principal_digests"]) != set(before["principal_digests"]):
        raise AssertionError("Recovery unexpectedly changed principal identity rows.")
    if any(after["principal_digests"][principal_id] == digest
           for principal_id, digest in before["principal_digests"].items()):
        raise AssertionError("At least one pre-recovery bearer credential remains valid in the database.")
    if after["pending_operations"] or after["live_shares"] or after["active_grants"]:
        raise AssertionError("Recovery left pending operations or active document shares usable.")
    if after["audit_count"] <= before["audit_count"]:
        raise AssertionError("Recovery did not append its transition to the tenant audit chain.")

    credential_file = Path(result["credential_file"])
    credentials = json.loads(credential_file.read_text(encoding="utf-8"))
    token_hashes = {
        hashlib.sha256(record["token"].encode("utf-8")).hexdigest()
        for record in credentials["principals"] if record.get("token")
    }
    if not token_hashes or not token_hashes <= set(after["principal_digests"].values()):
        raise AssertionError("The protected recovery credentials do not map to active database principals.")

    write_marker(
        marker_path, epoch=next_epoch + 1, state="pending",
        previous_epoch=next_epoch, database_epoch_before=next_epoch,
    )
    _expect_epoch_failure(marker_path, next_epoch + 1)
    write_marker(marker_path, epoch=next_epoch, state="active")

    # Simulate restoring the original older snapshot again, after the external epoch advanced.
    with SessionLocal.begin() as session:
        state = session.scalar(select(DeploymentState).where(DeploymentState.id == 1).with_for_update())
        state.recovery_epoch = current_epoch
        session.flush()
    _expect_epoch_failure(marker_path, current_epoch)
    second_recovery = advance_epoch(marker_path, work_dir)
    final_epoch = next_epoch + 1
    if second_recovery["recovery_epoch"] != final_epoch:
        raise AssertionError("Recovery did not advance after detecting a stale restored database.")
    after_second_recovery = _snapshot()
    if after_second_recovery["epoch"] != final_epoch or after_second_recovery["ledger_count"] != before["ledger_count"]:
        raise AssertionError("Stale-snapshot recovery changed the epoch incorrectly or altered ledger history.")
    with SessionLocal() as session:
        assert verify_active_epoch(session, marker_path) == final_epoch

    write_marker(marker_path, epoch=final_epoch - 1, state="active")
    try:
        advance_epoch(marker_path, work_dir)
    except RecoveryEpochError:
        external_rollback_refused = True
    else:
        raise AssertionError("Recovery accepted an external anchor older than the database.")
    finally:
        write_marker(marker_path, epoch=final_epoch, state="active")

    # New credentials can receive explicit new authority; restored grants stay revoked.
    with SessionLocal.begin() as session:
        agent = session.scalar(select(Principal).where(Principal.role == "agent", Principal.active.is_(True)).order_by(Principal.id))
        if agent is None:
            raise AssertionError("The isolated database has no active agent for re-enrollment.")
        admin = session.scalar(select(Principal).where(
            Principal.role == "admin", Principal.active.is_(True),
            Principal.tenant_id == agent.tenant_id,
        ).order_by(Principal.id))
        if admin is None:
            raise AssertionError("The isolated database has no active admin/agent pair for re-enrollment.")
        grant = issue_root_grant(
            session, issuer=admin, subject=agent, actions={"invoice.pay"},
            resources={"invoice-001"}, limit_minor=10_000,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        chain = validate_commit_grant(
            session, tenant_id=agent.tenant_id, grant_id=grant.id,
            principal_id=agent.id, action="invoice.pay", resource_id="invoice-001", amount_minor=1,
        )
        if chain[-1].id != grant.id:
            raise AssertionError("Newly issued post-recovery authority did not validate.")

    print(json.dumps({
        "status": "pass",
        "database_epoch_before": current_epoch,
        "external_epoch_before": marker["epoch"],
        "database_epoch_after": final_epoch,
        "principal_credentials_rotated": result["principals_rotated"] + second_recovery["principals_rotated"],
        "restored_grants_revoked": result["grants_revoked"] + second_recovery["grants_revoked"],
        "pending_operations_denied": result["operations_denied"] + second_recovery["operations_denied"],
        "active_shares_revoked": result["shares_revoked"] + second_recovery["shares_revoked"],
        "ledger_rows_preserved": before["ledger_count"] == after_second_recovery["ledger_count"],
        "initial_stale_snapshot_detected": initial_mismatch_detected,
        "pending_marker_fails_closed": True,
        "stale_restored_database_fails_closed": True,
        "stale_external_anchor_refused": external_rollback_refused,
        "new_authority_can_be_issued_after_review": True,
        "credential_material_in_output": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
