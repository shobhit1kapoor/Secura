"""Fail-closed coordination between a protected external recovery epoch and DB state."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import DeploymentState


FORMAT = "secura.deployment_epoch.v1"


class RecoveryEpochError(RuntimeError):
    pass


def read_marker(path: Path) -> dict[str, Any]:
    try:
        if path.is_symlink() or not path.is_file():
            raise RecoveryEpochError("The external recovery epoch marker is missing or unsafe.")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise RecoveryEpochError("The external recovery epoch marker cannot be read.") from error
    if not isinstance(value, dict) or value.get("format") != FORMAT:
        raise RecoveryEpochError("The external recovery epoch marker has an unsupported format.")
    epoch = value.get("epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise RecoveryEpochError("The external recovery epoch marker has an invalid epoch.")
    if value.get("state") not in {"active", "pending"}:
        raise RecoveryEpochError("The external recovery epoch marker has an invalid state.")
    if value["state"] == "pending":
        previous = value.get("previous_epoch")
        database_before = value.get("database_epoch_before")
        if (isinstance(previous, bool) or not isinstance(previous, int) or previous + 1 != epoch
                or isinstance(database_before, bool) or not isinstance(database_before, int)
                or not 1 <= database_before <= previous):
            raise RecoveryEpochError("The pending recovery epoch does not follow its prior epoch.")
    return value


def write_marker(
    path: Path, *, epoch: int, state: str, previous_epoch: int | None = None,
    database_epoch_before: int | None = None,
) -> None:
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
        raise RecoveryEpochError("Recovery epoch must be a positive integer.")
    if state not in {"active", "pending"}:
        raise RecoveryEpochError("Recovery epoch state must be active or pending.")
    if state == "pending" and (
        previous_epoch != epoch - 1 or database_epoch_before is None
        or isinstance(database_epoch_before, bool)
        or not 1 <= database_epoch_before <= previous_epoch
    ):
        raise RecoveryEpochError("A pending epoch must bind the prior external and database epochs.")
    value: dict[str, Any] = {"format": FORMAT, "epoch": epoch, "state": state}
    if state == "pending":
        value["previous_epoch"] = previous_epoch
        value["database_epoch_before"] = database_epoch_before
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            temporary_path.chmod(0o600)
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def database_epoch(session: Session) -> int:
    row = session.scalar(select(DeploymentState).where(DeploymentState.id == 1))
    if row is None:
        raise RecoveryEpochError("The database recovery epoch has not been initialized.")
    return row.recovery_epoch


def verify_active_epoch(session: Session, marker_path: Path) -> int:
    marker = read_marker(marker_path)
    if marker["state"] != "active":
        raise RecoveryEpochError("Recovery is pending; the deployment must remain closed.")
    stored_epoch = database_epoch(session)
    if marker["epoch"] != stored_epoch:
        raise RecoveryEpochError(
            f"Recovery epoch mismatch (external={marker['epoch']}, database={stored_epoch}); refusing service."
        )
    return stored_epoch
