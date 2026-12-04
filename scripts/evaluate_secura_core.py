"""Run Secura's deterministic PostgreSQL security/recovery lane and emit raw evidence."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import text

from secura.db import SessionLocal
from secura.signing import sign_claims


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path(__file__).with_name("secura_core_scenarios.json")
SOURCE_DIRS = (ROOT / "src/secura", ROOT / "integrations")
SOURCE_FILES = (
    ROOT / "docker-compose.secura-stack.yml",
    ROOT / "Dockerfile.secura-api",
    ROOT / "pyproject.toml",
    ROOT / "requirements.txt",
    ROOT / "scripts/compose_secura.ps1",
    ROOT / "scripts/secura_commit_controls.json",
    ROOT / "scripts/evaluate_secura_core.py",
    ROOT / "scripts/verify_secura_evaluation.py",
    ROOT / "scripts/verify_audit_bundle.py",
    ROOT / "scripts/anchor_audit_bundle.py",
    ROOT / "scripts/smoke_secura_official_nlip_client.py",
    ROOT / "spec/nlip/secura-actions.v1.schema.json",
    ROOT / "tests/test_secura_nlip_contract.py",
    MANIFEST_PATH,
)
DEPENDENCIES = (
    "secura-runtime", "fastapi", "SQLAlchemy", "alembic", "psycopg",
    "nlip-sdk", "mcp", "ag2", "langgraph",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def source_fingerprint() -> dict[str, Any]:
    paths = [path for directory in SOURCE_DIRS for path in directory.rglob("*.py")]
    paths.extend(path for path in SOURCE_FILES if path.is_file())
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    paths.extend(ROOT / "scripts" / item["script"] for item in manifest["scenarios"])
    records = {
        path.relative_to(ROOT).as_posix(): digest_bytes(path.read_bytes())
        for path in sorted(set(paths))
        if "__pycache__" not in path.parts
    }
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    return {"sha256": digest_bytes(canonical), "files": records}


def dependency_versions() -> dict[str, str | None]:
    result = {}
    for package in DEPENDENCIES:
        try:
            result[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            result[package] = None
    return result


def database_context() -> dict[str, Any]:
    with SessionLocal() as session:
        postgres = session.execute(text("SELECT current_setting('server_version')")).scalar_one()
        migration = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    return {"postgres_version": postgres, "alembic_version": migration}


def redact(text_value: str) -> str:
    text_value = re.sub(
        r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", text_value,
    )
    text_value = re.sub(
        r"(?i)(SECURA_[A-Z0-9_]*(?:TOKEN|PASSWORD|SECRET|KEY)[A-Z0-9_]*\s*=\s*)[^\s]+",
        r"\1[REDACTED]", text_value,
    )
    text_value = re.sub(
        r"(?i)([\"']?\b(?:access[_-]?token|refresh[_-]?token|agent[_-]?token|"
        r"api[_-]?key|client[_-]?secret|idempotency[_-]?key|password|secret|"
        r"private[_-]?key|credential)\b[\"']?\s*[:=]\s*[\"']?)"
        r"([^\"'\s,}\]]+)",
        r"\1[REDACTED]", text_value,
    )
    text_value = re.sub(
        r"(?i)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\beyJ[A-Za-z0-9_-]{12,}"
        r"\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "[REDACTED]", text_value,
    )
    return text_value


def run_scenario(scenario: dict[str, Any], *, timeout_seconds: int) -> dict[str, Any]:
    script = (ROOT / "scripts" / scenario["script"]).resolve()
    if not script.is_relative_to(ROOT) or not script.is_file():
        raise RuntimeError(f"Scenario script is missing or outside the repository: {scenario['id']}")
    command = [sys.executable, str(script)]
    command.extend(str(value) for value in scenario.get("arguments", []))
    if scenario["id"] == "mcp_approval_boundary":
        command.extend(["--api-url", os.environ.get("SECURA_API_BASE_URL", "https://secura-proxy")])
    env = dict(os.environ)
    started_at = utc_now()
    start = time.perf_counter()
    try:
        result = subprocess.run(
            command, cwd=ROOT, env=env, capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=timeout_seconds, check=False,
        )
        elapsed = round((time.perf_counter() - start) * 1000, 3)
        stdout, stderr = redact(result.stdout), redact(result.stderr)
        passed = result.returncode == 0 and "PASS" in stdout
        return {
            "id": scenario["id"], "status": "pass" if passed else "fail",
            "script": scenario["script"], "command": command,
            "started_at": started_at, "duration_ms": elapsed,
            "exit_code": result.returncode,
            "stdout_sha256": digest_bytes(stdout.encode("utf-8")),
            "stdout": stdout, "stderr": stderr,
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = round((time.perf_counter() - start) * 1000, 3)
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        stdout, stderr = redact(stdout), redact(stderr)
        return {
            "id": scenario["id"], "status": "incomplete",
            "script": scenario["script"], "command": command,
            "started_at": started_at, "duration_ms": elapsed,
            "exit_code": None, "timeout_seconds": timeout_seconds,
            "stdout_sha256": digest_bytes(stdout.encode("utf-8")),
            "stdout": stdout, "stderr": stderr,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report-dir", type=Path,
                        default=Path(os.environ.get("SECURA_EVAL_REPORT_DIR", "runs/secura-evaluations")))
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--scenario", action="append", dest="selected_scenarios")
    args = parser.parse_args()
    if not 30 <= args.timeout_seconds <= 7200:
        parser.error("--timeout-seconds must be between 30 and 7200")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    selected = set(args.selected_scenarios or [item["id"] for item in manifest["scenarios"]])
    known = {item["id"] for item in manifest["scenarios"]}
    unknown = selected - known
    if unknown:
        parser.error(f"unknown scenario id(s): {', '.join(sorted(unknown))}")

    run_id = str(uuid.uuid4())
    started_at = utc_now()
    try:
        database = database_context()
    except Exception as exc:
        raise SystemExit(f"Evaluation requires a healthy PostgreSQL database at the configured Secura URL: {type(exc).__name__}") from exc

    records = [
        run_scenario(scenario, timeout_seconds=args.timeout_seconds)
        for scenario in manifest["scenarios"] if scenario["id"] in selected
    ]
    passed = sum(record["status"] == "pass" for record in records)
    report = {
        "schema": "secura.evaluation.run.v1",
        "lane": manifest["lane"],
        "scenario_manifest": {
            "schema": manifest["schema"],
            "sha256": digest_bytes(MANIFEST_PATH.read_bytes()),
            "selected_scenarios": [item for item in manifest["scenarios"] if item["id"] in selected],
        },
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": utc_now(),
        "host": {
            "platform": platform.platform(), "architecture": platform.machine(),
            "python": platform.python_version(), "cpu_count": os.cpu_count(),
            "cgroup_memory_limit": Path("/sys/fs/cgroup/memory.max").read_text().strip()
            if Path("/sys/fs/cgroup/memory.max").is_file() else None,
        },
        "dependencies": dependency_versions(),
        "database": database,
        "source_fingerprint": source_fingerprint(),
        "scenario_denominator": len(records),
        "scenario_execution_denominator": len(records),
        "scenario_pass_count": passed,
        "scenario_fail_count": sum(record["status"] == "fail" for record in records),
        "scenario_incomplete_count": sum(record["status"] == "incomplete" for record in records),
        "records_retained": True,
        "raw_records": records,
        "interpretation_limits": manifest["interpretation_limits"],
    }
    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / f"secura-core-{started_at.replace(':', '').replace('-', '')}-{run_id[:8]}.json"
    temporary_path = report_path.with_suffix(".json.partial")
    temporary_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary_path.replace(report_path)
    signed_claims = {
        "schema": "secura.evaluation.signed-report.v1",
        "report_name": report_path.name,
        "report_sha256": digest_bytes(report_path.read_bytes()),
        "run_id": run_id,
        "source_sha256": report["source_fingerprint"]["sha256"],
    }
    key_id, signature = sign_claims(
        json.dumps(signed_claims, sort_keys=True, separators=(",", ":")).encode("utf-8"),
    )
    signature_path = report_path.with_suffix(".sig.json")
    signature_temporary = signature_path.with_suffix(".sig.json.partial")
    signature_temporary.write_text(json.dumps({
        "schema": "secura.evaluation.signature.v1",
        "claims": signed_claims,
        "key_id": key_id,
        "signature": signature,
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    signature_temporary.replace(signature_path)
    print(json.dumps({
        "report": str(report_path), "signature": str(signature_path), "key_id": key_id,
        "run_id": run_id,
        "scenario_denominator": len(records), "scenario_pass_count": passed,
        "scenario_fail_count": report["scenario_fail_count"],
        "scenario_incomplete_count": report["scenario_incomplete_count"],
        "source_sha256": report["source_fingerprint"]["sha256"],
    }, sort_keys=True))
    return 0 if passed == len(records) else 1


if __name__ == "__main__":
    sys.exit(main())
