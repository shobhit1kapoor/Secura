"""Measure the real Secura HTTPS prepare/approve/commit path under contention.

The fixture and all resulting finance effects are synthetic and local. The
benchmark excludes fixture creation, HTTP health warm-up, and final evidence
verification from request latency measurements. The default topology shares a
root grant and tenant budget; the per-worker control uses separate resource-
scoped grants while preserving the shared tenant budget and finance accounts.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import requests
from sqlalchemy import select, text

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secura.capabilities import issue_root_grant
from secura.db import SessionLocal
from secura.finance import initialize_finance_accounts
from secura.models import (
    Budget, CapabilityGrant, ExecutionReceipt, Invoice, LedgerEntry, Operation,
    Principal, Vendor,
)
from secura.signing import verify_claims


AMOUNT_MINOR = 100
_thread_local = threading.local()
_LOCK_WAIT_QUERY = text("""
    SELECT
        waiting.wait_event,
        waiting_lock.locktype,
        locked_relation.relname AS relation_name,
        regexp_replace(left(waiting.query, 300), '[[:space:]]+', ' ', 'g') AS waiter_query,
        blocking.state AS blocker_state,
        regexp_replace(left(blocking.query, 300), '[[:space:]]+', ' ', 'g') AS blocker_query
    FROM pg_stat_activity AS waiting
    CROSS JOIN LATERAL unnest(pg_blocking_pids(waiting.pid)) AS blocker_pid(pid)
    JOIN pg_stat_activity AS blocking ON blocking.pid = blocker_pid.pid
    LEFT JOIN pg_locks AS waiting_lock
        ON waiting_lock.pid = waiting.pid AND waiting_lock.granted = false
    LEFT JOIN pg_class AS locked_relation ON locked_relation.oid = waiting_lock.relation
    WHERE waiting.datname = current_database()
      AND waiting.pid <> pg_backend_pid()
      AND waiting.state = 'active'
      AND waiting.wait_event_type = 'Lock'
""")


def _principal(tenant: str, name: str, role: str) -> tuple[Principal, str]:
    token = secrets.token_urlsafe(32)
    return Principal(
        tenant_id=tenant, name=name, role=role,
        token_digest=hashlib.sha256(token.encode()).hexdigest(),
    ), token


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    # Nearest-rank percentile; report the method so small runs are interpretable.
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return round(ordered[index], 3)


def _summarize(values: list[float]) -> dict[str, float | int]:
    return {
        "count": len(values),
        "p50_ms": _percentile(values, 0.50),
        "p95_ms": _percentile(values, 0.95),
        "p99_ms": _percentile(values, 0.99),
        "max_ms": round(max(values), 3) if values else 0.0,
    }


class PostgresLockWaitSampler:
    """Sample live database blockers during the measured HTTP workload."""

    def __init__(self, interval_ms: int = 20):
        self.interval_ms = interval_ms
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._sample_count = 0
        self._blocked_sample_count = 0
        self._errors: Counter[str] = Counter()
        self._wait_shapes: Counter[tuple[str, str, str, str, str, str]] = Counter()

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("PostgreSQL lock sampler is already running")
        self._stop.clear()
        self._ready.clear()
        self._thread = threading.Thread(target=self._run, name="secura-pg-lock-sampler", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            self.stop()
            raise RuntimeError("PostgreSQL lock sampler did not complete its initial sample")

    def stop(self) -> None:
        thread = self._thread
        if thread is None:
            return
        self._stop.set()
        thread.join(timeout=5)
        if thread.is_alive():
            raise RuntimeError("PostgreSQL lock sampler did not stop cleanly")
        self._thread = None

    def _run(self) -> None:
        interval = self.interval_ms / 1000
        while not self._stop.is_set():
            try:
                with SessionLocal() as session:
                    rows = session.execute(_LOCK_WAIT_QUERY).mappings().all()
                with self._lock:
                    self._sample_count += 1
                    self._blocked_sample_count += len(rows)
                    for row in rows:
                        shape = (
                            str(row["wait_event"] or ""), str(row["locktype"] or ""),
                            str(row["relation_name"] or ""), str(row["waiter_query"] or ""),
                            str(row["blocker_state"] or ""), str(row["blocker_query"] or ""),
                        )
                        self._wait_shapes[shape] += 1
            except Exception as exc:
                with self._lock:
                    self._errors[type(exc).__name__] += 1
                    self._sample_count += 1
            finally:
                self._ready.set()
            self._stop.wait(interval)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            waits = [
                {
                    "wait_event": key[0], "locktype": key[1],
                    "relation": key[2] or None, "waiter_query": key[3],
                    "blocker_state": key[4], "blocker_query": key[5],
                    "sample_count": count,
                }
                for key, count in self._wait_shapes.most_common(30)
            ]
            return {
                "sampling_interval_ms": self.interval_ms,
                "sample_count": self._sample_count,
                "blocked_backend_samples": self._blocked_sample_count,
                "sample_errors": dict(self._errors),
                "unique_wait_shapes": len(self._wait_shapes),
                "top_waits": waits,
                "interpretation_limit": "Sample counts are approximate observations, not lock-wait durations; polling adds load and invalidates latency comparisons with unsampled runs.",
            }


def _session() -> requests.Session:
    session = getattr(_thread_local, "http", None)
    if session is None:
        session = requests.Session()
        session.trust_env = True
        _thread_local.http = session
    return session


def _request(base_url: str, token: str, method: str, path: str,
             body: dict[str, object] | None = None) -> tuple[dict[str, object], float]:
    started = time.perf_counter()
    response = _session().request(
        method, f"{base_url}{path}",
        headers={"Authorization": f"Bearer {token}"},
        json=body, timeout=(5, 30), allow_redirects=False,
    )
    elapsed_ms = (time.perf_counter() - started) * 1000
    try:
        payload = response.json()
    except ValueError:
        payload = {"body": response.text[:500]}
    if response.status_code not in {200, 201}:
        raise RuntimeError(
            f"{method} {path} returned {response.status_code}: "
            f"{json.dumps(payload, sort_keys=True)[:800]}"
        )
    if not isinstance(payload, dict):
        raise RuntimeError(f"{method} {path} returned a non-object response")
    return payload, elapsed_ms


def _one_operation(index: int, *, base_url: str, agent_token: str,
                   approver_token: str, invoice_id: str, suffix: str) -> dict[str, object]:
    started = time.perf_counter()
    key = f"effect-bench-{suffix}-{index:04d}-{uuid4().hex}"
    prepared, prepare_ms = _request(
        base_url, agent_token, "POST", "/api/v1/payments/prepare",
        {"invoice_id": invoice_id, "idempotency_key": key},
    )
    operation_id = str(prepared.get("id", ""))
    if not operation_id or prepared.get("state") != "awaiting_approval":
        raise RuntimeError(f"prepare returned an unexpected operation: {prepared}")
    approved, approval_ms = _request(
        base_url, approver_token, "POST", f"/api/v1/payments/{operation_id}/approve",
    )
    if approved.get("state") != "authorized":
        raise RuntimeError(f"approval returned an unexpected operation: {approved}")
    committed, commit_ms = _request(
        base_url, agent_token, "POST", f"/api/v1/payments/{operation_id}/commit",
    )
    if committed.get("status") != "committed":
        raise RuntimeError(f"commit returned an unexpected outcome: {committed}")
    return {
        "index": index,
        "invoice_id": invoice_id,
        "operation_id": operation_id,
        "prepare_ms": prepare_ms,
        "approval_ms": approval_ms,
        "commit_ms": commit_ms,
        "flow_ms": (time.perf_counter() - started) * 1000,
    }


def _seed(operations: int, concurrency: int,
          authority_topology: str) -> dict[str, object]:
    suffix = uuid4().hex[:12]
    tenant = f"effectbench-{suffix}"
    amount = operations * AMOUNT_MINOR
    admin, _ = _principal(tenant, "Benchmark Owner", "admin")
    worker_count = concurrency if authority_topology == "per_worker_grant" else 1
    agents = [
        _principal(tenant, f"Benchmark Agent {index:02d}", "agent")
        for index in range(worker_count)
    ]
    approvers = [
        _principal(tenant, f"Benchmark Approver {index:02d}", "approver")
        for index in range(concurrency)
    ]
    vendor_id = f"bench-vendor-{suffix}"
    invoices = [f"bench-invoice-{index:04d}-{suffix}" for index in range(operations)]

    with SessionLocal.begin() as session:
        session.add_all([
            admin, *(row for row, _ in agents),
            *(row for row, _ in approvers),
        ])
        session.flush()
        session.add(Vendor(
            id=vendor_id, tenant_id=tenant, name="Synthetic Latency Benchmark Vendor",
            destination=f"synthetic-benchmark-destination-{suffix}",
        ))
        session.flush()
        session.add_all([
            Invoice(
                id=invoice_id, tenant_id=tenant, vendor_id=vendor_id,
                amount_minor=AMOUNT_MINOR, currency="USD",
            )
            for invoice_id in invoices
        ])
        session.add(Budget(
            id=f"budget-{tenant}", tenant_id=tenant,
            limit_minor=amount, spent_minor=0,
        ))
        session.flush()
        initialize_finance_accounts(session, tenant_id=tenant, opening_cash_minor=amount)
        invoice_groups = [
            {invoice_id for index, invoice_id in enumerate(invoices)
             if index % worker_count == worker_index}
            for worker_index in range(worker_count)
        ]
        grants = [
            issue_root_grant(
                session, issuer=admin, subject=agents[worker_index][0],
                actions={"invoice.pay"}, resources=invoice_groups[worker_index],
                limit_minor=len(invoice_groups[worker_index]) * AMOUNT_MINOR,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
            for worker_index in range(worker_count)
        ]

    return {
        "tenant_id": tenant,
        "suffix": suffix,
        "invoice_ids": invoices,
        "agent_tokens": [token for _, token in agents],
        "approver_tokens": [token for _, token in approvers],
        "grant_ids": [grant.id for grant in grants],
        "authority_topology": authority_topology,
        "operations": operations,
    }


def _verify_effects(fixture: dict[str, object]) -> dict[str, int]:
    tenant = str(fixture["tenant_id"])
    count = int(fixture["operations"])
    expected_ids = set(fixture["invoice_ids"])
    expected_grants = set(fixture["grant_ids"])
    with SessionLocal() as session:
        invoices = session.scalars(select(Invoice).where(
            Invoice.tenant_id == tenant, Invoice.id.in_(expected_ids),
        )).all()
        operations = session.scalars(select(Operation).where(
            Operation.tenant_id == tenant, Operation.invoice_id.in_(expected_ids),
        )).all()
        entries = session.scalars(select(LedgerEntry).where(
            LedgerEntry.tenant_id == tenant, LedgerEntry.operation_id.is_not(None),
        )).all()
        receipts = session.scalars(select(ExecutionReceipt).where(
            ExecutionReceipt.tenant_id == tenant,
        )).all()
        grants = session.scalars(select(CapabilityGrant).where(
            CapabilityGrant.tenant_id == tenant,
            CapabilityGrant.id.in_(expected_grants),
        )).all()
        budget = session.scalar(select(Budget).where(Budget.tenant_id == tenant))
        assert budget is not None
        assert len(invoices) == count and all(invoice.settled for invoice in invoices)
        assert len(operations) == count and all(op.state == "committed" for op in operations)
        assert len(entries) == count and all(
            row.debit_minor == row.credit_minor == AMOUNT_MINOR for row in entries
        )
        assert len(receipts) == count
        assert len(grants) == len(expected_grants)
        assert sum(grant.spent_minor for grant in grants) == count * AMOUNT_MINOR
        assert all(grant.delegated_minor == 0 for grant in grants)
        for receipt in receipts:
            assert verify_claims(
                receipt.key_id, receipt.claims_json.encode("utf-8"), receipt.signature,
            ), f"invalid receipt signature: {receipt.id}"
        assert budget.spent_minor == count * AMOUNT_MINOR
        db_info = {
            "postgres_version": session.execute(
                text("SELECT current_setting('server_version')")
            ).scalar_one(),
            "alembic_revision": session.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one_or_none(),
        }
    return {
        "invoices_settled": len(invoices),
        "operations_committed": len(operations),
        "balanced_journal_entries": len(entries),
        "signed_receipts_verified": len(receipts),
        "authority_grants_verified": len(grants),
        "authority_spent_minor": sum(grant.spent_minor for grant in grants),
        "budget_spent_minor": budget.spent_minor,
        **db_info,
    }


def _run_repetition(repetition: int, *, operations: int, concurrency: int,
                    authority_topology: str,
                    base_url: str,
                    lock_sampler: PostgresLockWaitSampler | None = None) -> dict[str, object]:
    fixture = _seed(operations, concurrency, authority_topology)
    results: list[dict[str, object]] = []
    started = time.perf_counter()
    if lock_sampler is not None:
        lock_sampler.start()
    try:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [
                pool.submit(
                    _one_operation, index,
                    base_url=base_url,
                    agent_token=str(fixture["agent_tokens"][index % len(fixture["agent_tokens"])]),
                    approver_token=str(fixture["approver_tokens"][index % concurrency]),
                    invoice_id=str(fixture["invoice_ids"][index]),
                    suffix=str(fixture["suffix"]),
                )
                for index in range(operations)
            ]
            for future in as_completed(futures):
                result = future.result()
                result["repetition"] = repetition
                results.append(result)
    finally:
        if lock_sampler is not None:
            lock_sampler.stop()
    wall_seconds = time.perf_counter() - started
    verification = _verify_effects(fixture)
    endpoint_metrics = {
        name: _summarize([float(row[f"{name}_ms"]) for row in results])
        for name in ("prepare", "approval", "commit", "flow")
    }
    assert len(results) == operations
    assert verification["signed_receipts_verified"] == operations
    return {
        "repetition": repetition,
        "tenant_id": fixture["tenant_id"],
        "operations": operations,
        "concurrency": concurrency,
        "authority_topology": authority_topology,
        "wall_seconds": round(wall_seconds, 3),
        "throughput_effects_per_second": round(operations / wall_seconds, 3),
        "latencies": endpoint_metrics,
        "database_verification": verification,
        "records": sorted(results, key=lambda row: int(row["index"])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operations", type=int, default=40)
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument(
        "--authority-topology", choices=("shared_grant", "per_worker_grant"),
        default="shared_grant",
    )
    parser.add_argument(
        "--sample-db-lock-waits", action="store_true",
        help="Sample pg_stat_activity blockers during HTTP flows; diagnostic only, adds database load.",
    )
    parser.add_argument("--lock-sample-interval-ms", type=int, default=20)
    parser.add_argument(
        "--api-url", default=os.getenv("SECURA_API_BASE_URL", "https://secura-proxy"),
    )
    args = parser.parse_args()
    if not 4 <= args.operations <= 64:
        parser.error("--operations must be between 4 and 64")
    if not 1 <= args.concurrency <= min(args.operations, 32):
        parser.error("--concurrency must be between 1 and min(operations, 32)")
    if not 1 <= args.repetitions <= 10:
        parser.error("--repetitions must be between 1 and 10")
    if not 5 <= args.lock_sample_interval_ms <= 1000:
        parser.error("--lock-sample-interval-ms must be between 5 and 1000")
    base_url = args.api_url.rstrip("/")
    if urlsplit(base_url).scheme != "https":
        parser.error("--api-url must use HTTPS")

    ready = requests.get(f"{base_url}/ready", timeout=(5, 10), allow_redirects=False)
    if ready.status_code != 200:
        raise RuntimeError(f"Secura HTTPS readiness check failed ({ready.status_code})")
    lock_sampler = PostgresLockWaitSampler(args.lock_sample_interval_ms) if args.sample_db_lock_waits else None
    repetitions = [
        _run_repetition(
            repetition, operations=args.operations,
            concurrency=args.concurrency,
            authority_topology=args.authority_topology,
            base_url=base_url,
            lock_sampler=lock_sampler,
        )
        for repetition in range(1, args.repetitions + 1)
    ]
    results = [row for run in repetitions for row in run["records"]]
    wall_seconds = sum(float(run["wall_seconds"]) for run in repetitions)
    endpoint_metrics = {
        name: _summarize([float(row[f"{name}_ms"]) for row in results])
        for name in ("prepare", "approval", "commit", "flow")
    }
    repeated_run_p95 = {
        name: {
            "median_ms": _percentile([
                float(run["latencies"][name]["p95_ms"]) for run in repetitions
            ], 0.50),
            "min_ms": min(float(run["latencies"][name]["p95_ms"]) for run in repetitions),
            "max_ms": max(float(run["latencies"][name]["p95_ms"]) for run in repetitions),
        }
        for name in ("prepare", "approval", "commit", "flow")
    }
    verification = {
        "repetitions": len(repetitions),
        "invoices_settled": sum(int(run["database_verification"]["invoices_settled"]) for run in repetitions),
        "operations_committed": sum(int(run["database_verification"]["operations_committed"]) for run in repetitions),
        "balanced_journal_entries": sum(int(run["database_verification"]["balanced_journal_entries"]) for run in repetitions),
        "signed_receipts_verified": sum(int(run["database_verification"]["signed_receipts_verified"]) for run in repetitions),
        "authority_grants_verified": sum(int(run["database_verification"]["authority_grants_verified"]) for run in repetitions),
        "authority_spent_minor": sum(int(run["database_verification"]["authority_spent_minor"]) for run in repetitions),
        "budget_spent_minor_per_repetition": args.operations * AMOUNT_MINOR,
        "postgres_version": repetitions[0]["database_verification"]["postgres_version"],
        "alembic_revision": repetitions[0]["database_verification"]["alembic_revision"],
    }
    report = {
        "schema": "secura.effect_latency_benchmark.v1",
        "benchmark": (
            "shared_authority_synthetic_payment_lock_diagnostic"
            if lock_sampler is not None else "shared_authority_synthetic_payment"
        ),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "endpoint_host": urlsplit(base_url).hostname,
        "operations": args.operations,
        "concurrency": args.concurrency,
        "authority_topology": args.authority_topology,
        "repetitions": args.repetitions,
        "total_operations": len(results),
        "amount_minor_per_operation": AMOUNT_MINOR,
        "percentile_method": "nearest_rank",
        "latencies": endpoint_metrics,
        "repeated_run_p95": repeated_run_p95,
        "throughput_effects_per_second": round(len(results) / wall_seconds, 3),
        "median_repetition_throughput_effects_per_second": _percentile([
            float(run["throughput_effects_per_second"]) for run in repetitions
        ], 0.50),
        "wall_seconds": round(wall_seconds, 3),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "sqlalchemy": importlib.metadata.version("SQLAlchemy"),
        },
        "database_verification": verification,
        "measurement_scope": [
            "Actual certificate-verified HTTPS requests through the local Caddy gateway.",
            "Prepare, separate approver decision, and commit are measured as separate HTTP requests.",
            "The tenant budget and finance accounts are shared in every topology; the shared_grant case also shares one root grant, while per_worker_grant gives each worker a separate resource-scoped root grant.",
            "Fixture creation, readiness, and final database/signature verification are excluded.",
            "All payment effects are synthetic PostgreSQL accounting; no bank or external service is contacted.",
            "Every repetition uses a fresh synthetic tenant; combined request percentiles and min/median/max per-run p95 values are reported.",
            "Repeated local runs characterize this machine and build, not production or cross-machine performance.",
        ] + ([
            "PostgreSQL lock waits were sampled during HTTP flows using a separate database connection; the sampler adds load, so these request latencies are diagnostic observations and not comparable to unsampled performance runs.",
            "Wait counts are approximate sample observations, not durations or unique transaction counts.",
        ] if lock_sampler is not None else []),
        "lock_wait_diagnostics": lock_sampler.snapshot() if lock_sampler is not None else None,
        "repetition_summaries": repetitions,
        "records": sorted(results, key=lambda row: (int(row["repetition"]), int(row["index"]))),
    }
    expected_operations = args.operations * args.repetitions
    assert len(results) == expected_operations
    assert verification["signed_receipts_verified"] == expected_operations
    print("PASS: all benchmark operations committed once with balanced journals and valid signed receipts")
    print("BENCHMARK: " + json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
