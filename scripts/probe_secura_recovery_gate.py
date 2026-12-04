"""Verify that the live HTTPS API closes and reopens around a pending epoch marker."""
from __future__ import annotations

import json
import os
from pathlib import Path
import ssl
import tempfile
import urllib.error
import urllib.request


FORMAT = "secura.deployment_epoch.v1"


def _read_marker(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(value, dict) or value.get("format") != FORMAT
            or value.get("state") != "active" or type(value.get("epoch")) is not int):
        raise RuntimeError("The local external recovery marker is not active and valid.")
    return value


def _write_marker(path: Path, value: dict[str, object]) -> None:
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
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


def _status(url: str, context: ssl.SSLContext) -> tuple[int, dict[str, object]]:
    try:
        with urllib.request.urlopen(url, context=context, timeout=8) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        try:
            payload = json.loads(error.read())
        except (ValueError, UnicodeDecodeError):
            payload = {}
        return error.code, payload


def main() -> int:
    runtime = os.environ.get("SECURA_RUNTIME_DIR")
    ca_path = os.environ.get("SECURA_LOCAL_CA_PATH")
    port = os.environ.get("SECURA_HTTPS_PORT", "8443")
    if not runtime or not ca_path:
        raise SystemExit("Run through scripts/compose_secura.ps1 verify-recovery-gate.")
    marker_path = Path(runtime) / "recovery-state" / "deployment-epoch.json"
    marker = _read_marker(marker_path)
    context = ssl.create_default_context(cafile=ca_path)
    url = f"https://localhost:{port}/ready"
    baseline, _ = _status(url, context)
    if baseline != 200:
        raise SystemExit(f"Baseline readiness failed with HTTP {baseline}.")

    pending = {
        "format": FORMAT, "epoch": marker["epoch"] + 1,
        "previous_epoch": marker["epoch"],
        "database_epoch_before": marker["epoch"], "state": "pending",
    }
    try:
        _write_marker(marker_path, pending)
        pending_status, pending_body = _status(url, context)
        detail = pending_body.get("detail", {}) if isinstance(pending_body, dict) else {}
        if pending_status != 503 or not isinstance(detail, dict) or detail.get("code") != "RECOVERY_REQUIRED":
            raise SystemExit(f"The HTTPS API did not fail closed on a pending marker: HTTP {pending_status}.")
    finally:
        _write_marker(marker_path, {
            "format": FORMAT, "epoch": marker["epoch"], "state": "active",
        })

    restored_status, _ = _status(url, context)
    if restored_status != 200:
        raise SystemExit(f"The HTTPS API did not recover after restoring the active marker: HTTP {restored_status}.")
    print(json.dumps({
        "status": "pass", "baseline_status": baseline,
        "pending_epoch_status": pending_status,
        "pending_epoch_code": "RECOVERY_REQUIRED",
        "restored_status": restored_status,
        "live_database_modified": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
