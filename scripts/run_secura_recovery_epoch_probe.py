"""Run the recovery-epoch transition against a disposable copy of the local database."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import uuid


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.secura-stack.yml"


def _run(args: list[str], *, env: dict[str, str] | None = None, input_file=None, stdout=None) -> subprocess.CompletedProcess:
    result = subprocess.run(
        args, cwd=ROOT, env=env, stdin=input_file, stdout=stdout,
        capture_output=stdout is None, check=False,
    )
    if result.returncode:
        detail = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Command failed ({args[-1]}): {detail[-1500:]}")
    return result


def _protect(path: Path, *, directory: bool = False) -> None:
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        if not user:
            raise RuntimeError("Could not determine the Windows account for recovery-probe ACLs.")
        grant = f"{user}:(OI)(CI)F" if directory else f"{user}:F"
        result = subprocess.run(
            ["icacls.exe", str(path), "/inheritance:r", "/grant:r", grant],
            capture_output=True, check=False,
        )
        if result.returncode:
            raise RuntimeError("Could not protect the disposable recovery-probe artifacts.")
    else:
        path.chmod(0o700 if directory else 0o600)


def main() -> int:
    runtime_text = os.environ.get("SECURA_RUNTIME_DIR")
    work_text = os.environ.get("SECURA_RECOVERY_WORK_HOST_DIR")
    if not runtime_text or not work_text:
        raise SystemExit("Run through scripts/compose_secura.ps1 verify-recovery-epoch.")
    runtime = Path(runtime_text).resolve()
    recovery_root = Path(work_text).resolve()
    if not recovery_root.is_relative_to(runtime):
        raise SystemExit("The recovery-probe workspace must stay inside the protected Secura runtime directory.")
    database_url_path = runtime / "secrets" / "database_url"
    if not database_url_path.is_file():
        raise SystemExit("The local Secura database URL file is missing.")
    database_url = database_url_path.read_text(encoding="ascii").strip()
    if not database_url.endswith("/secura_demo"):
        raise SystemExit("The local database URL does not identify the expected demo database.")

    scratch_name = f"secura_epoch_{uuid.uuid4().hex[:12]}"
    scratch_url = database_url.rsplit("/", 1)[0] + "/" + scratch_name
    lab_root = recovery_root / f"verify-epoch-{uuid.uuid4().hex}"
    state_dir = lab_root / "state"
    work_dir = lab_root / "work"
    state_dir.mkdir(parents=True)
    work_dir.mkdir()
    _protect(lab_root, directory=True)
    _protect(state_dir, directory=True)
    _protect(work_dir, directory=True)
    marker = state_dir / "deployment-epoch.json"
    scratch_url_file = work_dir / "database-url"
    pgdump = lab_root / "database.dump"
    scratch_created = False

    try:
        result = _run([
            "docker", "compose", "-f", str(COMPOSE), "exec", "-T", "secura-postgres",
            "psql", "-U", "secura", "-d", "secura_demo", "-At",
            "-c", "SELECT recovery_epoch FROM secura_deployment_state WHERE id = 1",
        ])
        source_epoch = int(result.stdout.decode("ascii").strip())
        marker.write_text(json.dumps({
            "format": "secura.deployment_epoch.v1", "epoch": source_epoch + 1, "state": "active",
        }, separators=(",", ":")) + "\n", encoding="ascii")
        _protect(marker)
        scratch_url_file.write_text(scratch_url, encoding="ascii")
        _protect(scratch_url_file)

        with pgdump.open("wb") as output:
            _run([
                "docker", "compose", "-f", str(COMPOSE), "exec", "-T", "secura-postgres",
                "pg_dump", "-U", "secura", "-Fc", "--no-owner", "--no-acl", "secura_demo",
            ], stdout=output)
        _protect(pgdump)
        _run([
            "docker", "compose", "-f", str(COMPOSE), "exec", "-T", "secura-postgres",
            "createdb", "-U", "secura", "-T", "template0", scratch_name,
        ])
        scratch_created = True
        with pgdump.open("rb") as source:
            _run([
                "docker", "compose", "-f", str(COMPOSE), "exec", "-T", "secura-postgres",
                "pg_restore", "--exit-on-error", "--no-owner", "--no-privileges",
                "-U", "secura", "-d", scratch_name,
            ], input_file=source, stdout=subprocess.DEVNULL)

        child_env = os.environ.copy()
        child_env["SECURA_RECOVERY_STATE_HOST_DIR"] = str(state_dir).replace("\\", "/")
        child_env["SECURA_RECOVERY_WORK_HOST_DIR"] = str(work_dir).replace("\\", "/")
        result = _run([
            "docker", "compose", "--profile", "recovery", "-f", str(COMPOSE),
            "run", "--no-deps", "--rm", "-e", "SECURA_DATABASE_URL_FILE=/recovery-work/database-url",
            "secura-recovery", "python", "scripts/verify_secura_recovery_epoch.py",
        ], env=child_env)
        output = result.stdout.decode("utf-8", errors="replace")
        lines = [line for line in output.splitlines() if line.strip()]
        report = json.loads(lines[-1])
        if report.get("status") != "pass":
            raise RuntimeError("The isolated recovery-epoch verifier did not report pass.")
        print(json.dumps(report, sort_keys=True))
        return 0
    finally:
        if scratch_created:
            _run([
                "docker", "compose", "-f", str(COMPOSE), "exec", "-T", "secura-postgres",
                "dropdb", "--if-exists", "-U", "secura", scratch_name,
            ])
        if lab_root.exists():
            if lab_root.resolve().parent != recovery_root:
                raise RuntimeError("Refusing to remove recovery-probe artifacts outside the protected workspace.")
            shutil.rmtree(lab_root)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError, RuntimeError) as error:
        raise SystemExit(str(error)) from error
