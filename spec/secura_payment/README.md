# Secura payment commit model

This bounded TLA+ model abstracts the PostgreSQL payment commit in `src/secura/kernel.py` and the grant-chain accounting in `src/secura/capabilities.py`. It explores two already-prepared invoices, each held by a different child grant under one root, competing for one tenant budget. Both children have $70 of reserved authority under a $140 root; the tenant has a $100 payment cap. Each operation needs a separate active approval. The model can interleave commit attempts with invoice/vendor changes, operation tampering, root/leaf revocation, approver deactivation, expiry, process crash/restart, and a lost-response retry.

## Run the model checker

Use Java 11 or later and the pinned TLA+ Tools **v1.7.4** command-line jar. The official release lists SHA-1 `bee4a54f3ee3d4afc347c3240ec2d9e93b075104` for `tla2tools.jar`; the verified jar's SHA-256 is `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`. Download it from the [official TLA+ release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4), then set `TLA2TOOLS_JAR` to its local path.

PowerShell:

```powershell
$env:TLA2TOOLS_JAR = 'C:\path\to\tla2tools.jar'
python scripts/run_secura_model_check.py
```

The runner checks the jar digest before invoking TLC, writes TLC state data beneath the ignored `.runtime/tlc/secura-payment/` directory, and returns TLC's exit status.

On Windows 11 with Java 17, TLC v1.7.4 explored **823,009 generated states** (**201,360 distinct**) to depth 20 with four workers and found no invariant violations. This result verifies only the finite abstraction described below.

## Invariants checked

- **Budget conservation:** tenant spend stays within its cap; root spend plus delegated authority is conserved; child spend reconciles to root spend.
- **Shared-budget race:** with two $70 operations and a $100 tenant cap, no reachable state commits both.
- **Commit admission:** each committed operation was active, separately approved, unmodified, and at the versions prepared when approved.
- **Atomic durable result:** a payment effect, balanced journal row, signed-receipt placeholder, and commit-audit placeholder appear together exactly once.
- **Safe denial:** stale, revoked, expired, tampered, or over-budget attempts cannot mutate the protected invoice or create effect evidence.
- **Retry after response loss:** retries return a terminal saved outcome without increasing effects or evidence counts.

## Scope and assumptions

The commit action represents the serialization point of Secura's one PostgreSQL transaction after the real service has acquired and revalidated its identity, approver, operation, grant chain, invoice, vendor, tenant-budget and account locks. A crash can happen between transactions, not in the middle of a committed database transaction. The model has two operations, one tenant, one currency, a two-level grant chain, one fixed payment amount, a finite clock, and no transaction reversal. It does not model Python/SQLAlchemy behavior, PostgreSQL lock/isolation implementation, cryptographic algorithms, HTTP/MCP/NLIP parsing, human approval quality, database corruption, host compromise, or unbounded workloads. It is an explicit-state safety check of this abstraction, not proof of the implementation or a replacement for the PostgreSQL race/crash tests.

The `Crash` action discards process availability while preserving durable state; `Restart` restores service. The model intentionally omits volatile in-transaction writes, so transaction atomicity is an assumption mapped to PostgreSQL and checked against the process-crash harness, not a property proved about PostgreSQL itself.
