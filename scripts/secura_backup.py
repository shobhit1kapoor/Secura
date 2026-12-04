from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.secura-stack.yml"
SERVICE = "secura-postgres"
DATABASE = "secura_demo"
REQUIRED_TABLES = (
    "secura_principals",
    "secura_protected_documents",
    "secura_capability_grants",
    "secura_ledger_entries",
    "secura_audit_events",
)


def runtime_root() -> Path:
    value = os.environ.get("SECURA_RUNTIME_DIR")
    if not value:
        raise RuntimeError("Set SECURA_RUNTIME_DIR by running scripts/compose_secura.ps1 first.")
    result = Path(value).resolve()
    if not result.is_dir():
        raise RuntimeError("The Secura local runtime directory does not exist.")
    return result


def compose(*args: str, input_file=None, stdout=None) -> subprocess.CompletedProcess:
    command = ["docker", "compose", "-f", str(COMPOSE), "exec", "-T", SERVICE, *args]
    if input_file is None:
        result = subprocess.run(command, cwd=ROOT, capture_output=True, check=False)
    else:
        result = subprocess.run(command, cwd=ROOT, stdin=input_file, stdout=stdout,
                                stderr=subprocess.PIPE, check=False)
    if result.returncode:
        detail = (result.stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Container command failed ({args[0]}): {detail[-1200:]}")
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        update_digest(digest, stream)
    return digest.hexdigest()


def update_digest(digest, stream) -> None:
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)


def protect_path(path: Path, *, directory: bool = False) -> None:
    if os.name == "nt":
        account = os.environ.get("USERNAME")
        if not account:
            raise RuntimeError("Could not determine the current Windows account for backup ACLs.")
        arguments = ["icacls", str(path), "/inheritance:r", "/grant:r",
                     f"{account}:(OI)(CI)F" if directory else f"{account}:F"]
        result = subprocess.run(arguments, capture_output=True, check=False)
        if result.returncode:
            raise RuntimeError("Could not restrict access to the local backup artifact.")
    else:
        path.chmod(0o700 if directory else 0o600)


def source_files(runtime: Path) -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = []
    for source, archive_name in (
        (runtime / "signing" / "secura-ed25519.key", "runtime/signing/secura-ed25519.key"),
        (runtime / "demo-tokens.json", "runtime/demo-tokens.json"),
        (runtime / "secura-local-root.crt", "runtime/secura-local-root.crt"),
    ):
        if source.is_file():
            files.append((source, archive_name))
    key_dir = runtime / "verification-keys"
    if key_dir.is_dir():
        for source in sorted(key_dir.iterdir()):
            if source.is_file() and not source.is_symlink():
                files.append((source, f"runtime/verification-keys/{source.name}"))
    if not any(name == "runtime/signing/secura-ed25519.key" for _, name in files):
        raise RuntimeError("The active signing key is missing; refusing to create a partial recovery bundle.")
    return files


def create_backup(destination: Path | None) -> Path:
    runtime = runtime_root()
    backup_dir = runtime / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    protect_path(backup_dir, directory=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = (destination or backup_dir / f"secura-local-{stamp}.zip").resolve()
    if not target.is_relative_to(backup_dir.resolve()):
        raise RuntimeError("Backup output must stay inside the protected local backups directory.")
    if target.exists():
        raise RuntimeError(f"Backup destination already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="secura-backup-") as temporary:
        temp = Path(temporary)
        dump_path = temp / "database.dump"
        dump_command = ["docker", "compose", "-f", str(COMPOSE), "exec", "-T", SERVICE,
                        "pg_dump", "-U", "secura", "-Fc", "--no-owner", "--no-acl", DATABASE]
        with dump_path.open("wb") as dump:
            result = subprocess.run(dump_command, cwd=ROOT, stdout=dump, stderr=subprocess.PIPE, check=False)
        if result.returncode:
            detail = result.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Database backup failed: {detail[-1200:]}")

        entries: dict[str, str] = {"database.dump": sha256(dump_path)}
        sources = source_files(runtime)
        for source, archive_name in sources:
            entries[archive_name] = sha256(source)
        manifest = {
            "format": "secura-local-recovery-bundle-v1",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "database": DATABASE,
            "scope": "single-host local recovery; credentials and signing keys are included",
            "sha256": entries,
        }
        manifest_path = temp / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        partial = target.with_suffix(target.suffix + ".partial")
        try:
            with zipfile.ZipFile(partial, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as bundle:
                bundle.write(dump_path, "database.dump", compress_type=zipfile.ZIP_STORED)
                for source, archive_name in sources:
                    bundle.write(source, archive_name)
                bundle.write(manifest_path, "manifest.json")
            protect_path(partial)
            os.replace(partial, target)
            protect_path(target)
        finally:
            if partial.exists():
                partial.unlink()
    return target


def validate_bundle(archive: zipfile.ZipFile) -> tuple[dict, list[str]]:
    names = archive.namelist()
    if len(names) != len(set(names)):
        raise RuntimeError("Backup archive contains duplicate paths.")
    for name in names:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name:
            raise RuntimeError("Backup archive contains an unsafe path.")
    if "manifest.json" not in names or "database.dump" not in names:
        raise RuntimeError("Backup archive is missing its manifest or database dump.")
    manifest = json.loads(archive.read("manifest.json"))
    if manifest.get("format") != "secura-local-recovery-bundle-v1":
        raise RuntimeError("Unsupported Secura recovery bundle format.")
    if "runtime/signing/secura-ed25519.key" not in names:
        raise RuntimeError("Backup archive is missing the active signing key.")
    checksums = manifest.get("sha256")
    if not isinstance(checksums, dict) or set(checksums) != set(names) - {"manifest.json"}:
        raise RuntimeError("Backup manifest does not cover every recovery payload.")
    for name, expected in checksums.items():
        digest_builder = hashlib.sha256()
        with archive.open(name) as payload:
            update_digest(digest_builder, payload)
        digest = digest_builder.hexdigest()
        if digest != expected:
            raise RuntimeError(f"Backup checksum mismatch: {name}")
    return manifest, names


def restore_check(bundle_path: Path) -> dict[str, object]:
    runtime = runtime_root()
    if not bundle_path.is_file():
        raise RuntimeError(f"Backup file not found: {bundle_path}")
    scratch_name = f"secura_restorecheck_{uuid.uuid4().hex[:12]}"
    with zipfile.ZipFile(bundle_path, "r") as bundle, tempfile.TemporaryDirectory(prefix="secura-restore-check-") as temporary:
        manifest, names = validate_bundle(bundle)
        dump_path = Path(temporary) / "database.dump"
        with bundle.open("database.dump") as source, dump_path.open("wb") as target:
            shutil.copyfileobj(source, target, length=1024 * 1024)
        compose("createdb", "-U", "secura", "-T", "template0", scratch_name)
        try:
            with dump_path.open("rb") as dump:
                compose("pg_restore", "--exit-on-error", "--no-owner", "--no-privileges",
                        "-U", "secura", "-d", scratch_name, input_file=dump, stdout=subprocess.DEVNULL)
            query = "SELECT current_setting('server_version_num'); SELECT version_num FROM alembic_version; " + "; ".join(
                f"SELECT count(*) FROM {table}" for table in REQUIRED_TABLES
            ) + ";"
            result = compose("psql", "-v", "ON_ERROR_STOP=1", "-U", "secura", "-d", scratch_name,
                             "-At", "-c", query)
            values = result.stdout.decode("utf-8", errors="replace").splitlines()
            if len(values) != 2 + len(REQUIRED_TABLES):
                raise RuntimeError("Restored database did not return all schema and resource checks.")
            version, migration = values[:2]
            counts = {table: int(value) for table, value in zip(REQUIRED_TABLES, values[2:])}
            if not migration or counts["secura_principals"] < 1 or counts["secura_protected_documents"] < 1:
                raise RuntimeError("Restored database is missing its migration state or demo identities/resources.")
            return {"format": manifest["format"], "postgres_version_num": version,
                    "alembic_version": migration, "row_counts": counts,
                    "verified_payloads": len(names) - 1, "live_database_modified": False}
        finally:
            compose("dropdb", "--if-exists", "-U", "secura", scratch_name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create and verify a protected local Secura recovery bundle.")
    subparsers = parser.add_subparsers(dest="action", required=True)
    backup_parser = subparsers.add_parser("backup")
    backup_parser.add_argument("--output", type=Path)
    check_parser = subparsers.add_parser("restore-check")
    check_parser.add_argument("--backup", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "backup":
            print(f"Local recovery bundle created: {create_backup(args.output)}")
        else:
            print(json.dumps(restore_check(args.backup.resolve()), indent=2, sort_keys=True))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError, RuntimeError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
