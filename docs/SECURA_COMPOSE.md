# Local Secura deployment

This deployment runs Secura's React console, FastAPI/NLIP service, PostgreSQL, database migrations, and a Caddy HTTPS gateway in Docker. It is intended for a reproducible local demonstration with synthetic data, not a public production service.

The decision and prerequisites for a future public HTTPS demo are recorded in [HTTPS_DEPLOYMENT_DECISION.md](HTTPS_DEPLOYMENT_DECISION.md).

## Requirements

- Windows with PowerShell and Docker Desktop using Linux containers.
- Docker Compose v2.

## Clean-install evidence

On December 4, 2026, the complete stack was built under a new Compose project with a fresh PostgreSQL volume and new local credentials/signing key. Alembic reached `a981f71c5d30`; certificate-verified HTTPS readiness and the web root returned 200. The API smoke flow passed against that empty database, covering delegated payment, administration, immutable document history and sharing, audit integrity, approvals, receipts, retries, revocation, and ledger balance. The pinned official NLIP client verified the local TLS certificate, received all 19 advertised actions, and round-tripped a conversation token. A second isolated project was built and exercised through Ubuntu WSL2 using a new database volume and the same local runtime credentials/signing key. Both projects' containers, networks, and volumes were removed. Their generated host runtime files remain at `%LOCALAPPDATA%\Secura\clean-install-check-20261204` for local cleanup and are not checked into the repository. Results and limits are recorded in [`clean_install_smoke_20261204.json`](clean_install_smoke_20261204.json). This validates Windows PowerShell and WSL2 with Docker Desktop's Linux engine; a native Linux or macOS Compose host has not been tested.

## Runtime dependency lock

The Compose API, migration, and evaluation images install the exact versions and artifact hashes in `requirements.lock.txt`. The lock is generated for Python 3.11 from `requirements-docker.in` with the pinned compiler in `requirements-lock-tools.txt`. `requirements.txt` remains the direct dependency range file for local development installs.

After intentionally changing runtime dependencies, regenerate the lock in a disposable container based on the same pinned Python image used by the API Dockerfile:

```powershell
docker run --rm -v "${PWD}:/work" -w /work python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1 sh -lc "python -m pip install --no-cache-dir -r requirements-lock-tools.txt && pip-compile --allow-unsafe --generate-hashes --strip-extras --resolver=backtracking --output-file=requirements.lock.txt requirements-docker.in"
```

Review the resulting lock diff and run the full deterministic evaluation before accepting it. The Docker build installs from the lock with `--require-hashes`; package installation itself uses `--no-deps` so it cannot silently resolve another dependency set.

## Start

From the Secura checkout, run:

```powershell
& .\scripts\compose_secura.ps1 up
```

The script creates random database credentials and the signing key under `%LOCALAPPDATA%\Secura\compose-runtime`, outside the OneDrive checkout, then builds the pinned images, applies migrations, waits for service health, exports the local root CA, and prints its SHA-256 fingerprint. The console is served at `https://localhost:8443` by default; set a different port with the script's `-HttpsPort` parameter.

The local Compose API enables one-click demo entry only for the synthetic `secura-demo` tenant. **Launch demo** creates random, four-hour agent and approver sessions; the database stores only their SHA-256 digests, and signing out revokes both. Neither session is an administrator token, and the endpoint returns not-found when demo mode is disabled. Keep `SECURA_DEMO_MODE` off for any deployment that can access non-demo data. Token sign-in remains available for the separate agent, approver, and administrator identities.

The local CA is not automatically installed in Windows trust stores. Review the printed fingerprint and exported certificate first. To trust it for the current Windows user, run:

```powershell
& .\scripts\compose_secura.ps1 trust-ca
```

Alternatively, keep trust scoped to a client process by setting `SECURA_CA_BUNDLE` to the exported `secura-local-root.crt` path. `SecuraClient` verifies the certificate and hostname; it does not disable TLS verification.

## Seed the synthetic demo

On a new local database, seed the synthetic principals and resources once:

```powershell
& .\scripts\compose_secura.ps1 seed-demo
```

Seeding refuses to run if the database already contains principals. The script generates local-only credentials and stores them in `%LOCALAPPDATA%\Secura\compose-runtime\demo-tokens.json`, protected by the runtime directory's user-only ACL. The file is outside the checkout; do not copy it into the repository or share it. The demo uses synthetic resources and does not move money or send external messages.

Open the console at `https://localhost:8443` and choose **Launch the interactive demo** to enter the synthetic approval workspace without token setup, with a quick switch between the demo agent and approver. Use **Sign in** to enter a local token when you need to demonstrate another principal. This is an interactive local preview, not a public production login.

## Isolated reference agent

Run the read-only reference agent in its locked-down container:

```powershell
& .\scripts\compose_secura.ps1 agent-demo
```

The agent can reach Secura only through the HTTPS proxy on a dedicated internal Docker network. It has no route to the database, API container, web container, signing-key mount, or public internet. Its bearer token and the proxy's public root certificate are mounted as read-only Compose secrets; the API database URL and signing keys are not mounted. The container runs as an unprivileged UID with a read-only root filesystem, no Linux capabilities, a small temporary filesystem, and process/memory limits. It lists only invoices visible to its own Secura identity and makes no payment request.

Run the AG2 and LangGraph framework adapters through their registered tool-call paths in the same restricted environment:

```powershell
& .\scripts\compose_secura.ps1 framework-demos
```

Each deterministic runner constructs the real framework tool set, verifies that no approval or administration tool is present, then performs an authorized invoice read through Secura. These runners do not call a hosted language model. The framework processes use the same gateway-only network, token/CA secrets, read-only root, dropped capabilities, and process/memory limits.

Re-run the container boundary probe at any time:

```powershell
& .\scripts\compose_secura.ps1 verify-agent-isolation
```

The probe fails unless each reference, AG2, and LangGraph container is unprivileged, has no effective capabilities or default route, cannot resolve the database/API/web services, cannot reach a public IP, has no database or signing-key secrets, and retains only its bounded writable temporary filesystem. The successful framework API reads separately prove that the boundary still leaves the intended HTTPS gateway path usable.

## Reproducible deterministic evaluation

Run the local PostgreSQL security and recovery lane after the stack is healthy:

```powershell
& .\scripts\compose_secura.ps1 evaluate-core
```

For the focused two-agent judge demo, run just that scenario and produce its own signed JSON report:

```powershell
& .\scripts\compose_secura.ps1 delegation-demo
```

To rerun the focused PostgreSQL API/resource scenario, including competing document-share reads and protected-state assertions:

```powershell
& .\scripts\compose_secura.ps1 api-smoke
```

For the effect-level mechanism comparison, run the five commit controls across benign payment, post-approval payee redirection, and post-approval grant revocation:

```powershell
& .\scripts\compose_secura.ps1 commit-controls-demo
```

The comparison persists the resulting invoice, budget, cash/payable accounts, balanced journal, and Secura receipt counts in independently seeded PostgreSQL tenants. All five configurations complete the benign effect (5/5). After the vendor destination changes following approval, Secura rejects the stale operation while four simplified controls execute against the originally approved destination (4/5 false accepts). After the invoice amount changes following approval, Secura rejects the stale operation while four controls settle the previously approved $20.00 against the now-$25.00 invoice (4/5 false accepts). After capability revocation, Secura and the control that revalidates authority at commit deny the effect; three controls without commit-time authority revalidation execute it (3/5 false accepts). These are one deterministic case per configuration and scenario, not statistical rates. They compare transparent test-only mechanisms over a common Secura preparation and separate-approval path, not complete implementations of named competitors. The local sink is synthetic and never contacts a bank or external destination. In the December 4 signed full evaluation, this ladder contributes 20 independently seeded control/scenario rows and passes all persisted-state assertions; the result remains a mechanism ablation, not a direct named-competitor comparison.

Measure the real HTTPS payment path under shared-authority contention:

```powershell
& .\scripts\compose_secura.ps1 effect-latency-demo
```

To isolate lock contention from one shared root grant, run the ten-repetition worker-scoped grant control:

```powershell
& .\scripts\compose_secura.ps1 authority-topology-demo
```

It uses the same 40 operations, 20 clients, tenant budget, and finance accounts. Each worker has a distinct identity and a separate grant scoped to its assigned invoices. The benchmark verifies the grant usage along with every committed effect. This compares grant-row topology while keeping tenant-wide budget and account locks in place.

Each workload runs ten independent repetitions of 40 synthetic payment flows. The focused commands each run 400 flows; `evaluate-core` runs a serial control plus both 20-client topologies, for 1,200 flows total. Each flow makes separate prepare, approver, and commit requests through the certificate-verified Caddy gateway. Every repetition uses a fresh tenant. Operations within a repetition share a tenant budget and finance accounts; the shared-grant topology also shares one root grant, while the per-worker topology gives each worker a separate resource-scoped root grant. The benchmark verifies every committed invoice, balanced journal entry, grant spend, budget spend, and receipt signature. It reports combined per-request p50/p95/p99/max and per-repetition p95 medians/ranges. Fixture creation and final verification are outside the measured interval.

In the latest signed evaluation (December 4, 2026; report `secura-core-20261204T201121.502871+0000-e4b4b633.json`; 13/13 scenarios passed), the 10-repetition serial control measured median throughput of 11.546 effects/second and median run-level full-flow p95 of 100.756 ms (range 94.185-113.993). At 20 clients with one shared grant, median throughput was 16.702 effects/second and median full-flow p95 was 1,463.093 ms (range 1,326.654-1,697.032). With separate worker grants and the same shared tenant budget/accounts, median throughput was 17.359 effects/second and median full-flow p95 was 1,294.873 ms (range 1,230.794-1,462.602). All 1,200 flows committed once with balanced journals and verified receipt signatures. Separate grants were faster in this run, but these local results do not establish a durable topology improvement. Shared-grant diagnostics still identify `secura_capability_grants` as the dominant commit lock. The 20 ms lock sampler recorded 316 scans and 10,893 blocked-backend samples; these are approximate observations, not lock durations, and sampler latency is not comparable with unsampled runs. The 50 ms p95 goal at 20 concurrent clients remains unmet. These are local repeated measurements, not production guarantees, cross-machine performance, or population-level confidence intervals.

The evaluator runs the API/NLIP and official MCP flows, an attenuated coordinator/worker/approver scenario, shared-budget and sibling-authority races, revocation ordering, and payment/disclosure crash recovery serially against PostgreSQL. Each scenario asserts persisted effects and prints raw evidence. The evaluator stores a JSON report under `%LOCALAPPDATA%\Secura\compose-runtime\evaluation-reports\reports`, including each script's output and exit status, source-file SHA-256 fingerprint, package/PostgreSQL/Alembic versions, timestamps, durations, and execution denominators. It preserves records in the local demo database for inspection. Report files receive a current-user-only Windows ACL.

The two-agent scenario creates unique synthetic identities and invoices. The coordinator and worker run as separate official MCP stdio clients with distinct bearer credentials. The coordinator delegates a single-invoice 2,000-unit grant; an out-of-parent delegation and the worker's sibling invoice read are rejected. The worker cannot commit before approval. A distinct approver authorizes the exact payment, after which the test checks the balanced journal, capability ancestry, signed receipt, and untouched out-of-scope invoices. Neither MCP agent process receives the database URL or signing private key.

Each report has a detached Ed25519 signature made with Secura's active signing key. Verify a local report with the matching public key from the local verification-key registry:

```powershell
$report = Get-ChildItem "$env:LOCALAPPDATA\Secura\compose-runtime\evaluation-reports\reports\secura-core-*.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$signature = Get-Content ($report.FullName -replace '\.json$', '.sig.json') -Raw | ConvertFrom-Json
$publicKey = Join-Path "$env:LOCALAPPDATA\Secura\compose-runtime\verification-keys" "$($signature.key_id).pub"
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
python scripts/verify_secura_evaluation.py $report.FullName --trusted-key $publicKey
```

The standalone verifier checks the report bytes, run/source metadata, trusted key ID, and Ed25519 signature; it does not need database access or the private key. The latest evaluator redacts bearer credentials, named token/credential fields, idempotency keys, AWS-style access IDs, and JWTs from captured stdout/stderr before signing. Its raw report, detached signature, and public key are published under `artifacts/evaluation/`; the four Gitleaks exceptions there are limited to source-manifest SHA-256 lines verified against the report's own manifest. Older raw captures that predate this redaction remain protected locally.

## External audit checkpoint anchor

The Evidence export and its public key can prove a signed audit prefix, but the database alone cannot tell a verifier that an older, valid prefix was restored. Retain the latest checkpoint separately from the database and every database backup. Export the complete bundle from the admin Evidence view, then run:

```powershell
$bundlePath = 'C:\path\to\audit-export.json'
$bundle = Get-Content -LiteralPath $bundlePath -Raw | ConvertFrom-Json
$trustedKey = Join-Path "$env:LOCALAPPDATA\Secura\compose-runtime\verification-keys" "$($bundle.checkpoint.key_id).pub"
$anchorPath = Join-Path "$env:LOCALAPPDATA\Secura\trust-anchors" "$($bundle.checkpoint.tenant_id).json"
python scripts/anchor_audit_bundle.py $bundlePath --trusted-key $trustedKey --output $anchorPath
python scripts/verify_audit_bundle.py $bundlePath --trusted-anchor $anchorPath
```

The public key must come from the independently preserved verification-key registry, not from the bundle. The anchoring command accepts the registry's raw `.pub` file, writes the checkpoint outside the database, and applies a current-user-only file ACL on Windows. Re-running it advances the retained head only when the new complete chain descends from the old anchor. Verification rejects older database restores, same-sequence forks, invalid signatures, another tenant, and untrusted rotated keys. After key rotation, independently validate the new public key and pass it to both commands (`--trusted-key` when anchoring; repeated `--trusted-key` when verifying). Preserve the trust-anchor file and its key history separately: this local file protects against database-only rollback, not an attacker who can replace the anchor, signing keys, and database together.


The latest signed deterministic run is `secura-core-20261204T201121.502871+0000-e4b4b633.json`, retained under `%LOCALAPPDATA%\Secura\compose-runtime\evaluation-reports\reports` and published with its signature/public key under `artifacts/evaluation/`. Its report SHA-256 is `539665eed98754f7c184eb8a741cc786066dbb22626adab7799477fe887d9995`; its Ed25519 signature verifies with key ID `5353affa3ada7374c1a5ea6487d0f99f`; its source fingerprint is `6fa3a4aeda935b0d9107dde3e1679ee08bb1e77490abdfab4eb7b0f623efd610`; all 13/13 scenarios pass. The lane covers the 20-row effect-level commit-control comparison, audit-anchor rollback checks, race/recovery scenarios, 1,200 payment flows, and the lock-wait diagnostic. Shared-grant throughput was 16.702 effects/second with median per-run full-flow p95 of 1,463.093 ms; separate worker grants reached 17.359 effects/second with full-flow p95 of 1,294.873 ms; serial control was 11.546 effects/second and 100.756 ms. The 50 ms concurrent p95 target remains unmet. The lock diagnostic sampled PostgreSQL 316 times and observed 10,893 blocked-backend samples. Samples are approximate observations, not lock durations, and polling adds load. This lane measures mechanism and recovery behavior only. It does not measure a live model, compare competitor implementations, estimate population rates from one suite run, or establish production readiness. The scenario manifest records these limits; retained upstream benchmark evaluators, benign utility, adaptive attacks, and uncertainty analysis remain open.

## Network and data boundaries

- Only the Caddy gateway publishes a host port, bound to loopback. The API and web containers are reachable through the gateway; PostgreSQL is reachable only from the internal backend network.
- The proxy connects to the isolated application network and a separate ingress bridge, so host publishing does not require exposing the API or database.
- The HTTPS gateway adds a restrictive Content Security Policy, denies framing, disables MIME sniffing, limits browser permissions, and sends a no-referrer policy. The policy permits only same-origin app/API code plus the Google Fonts stylesheet/font hosts used by the existing design.
- The database volume, Caddy's local CA, signing key, and verification-key directory persist across restarts. The `down` action retains volumes and local credentials.
- Stop the stack with `& .\scripts\compose_secura.ps1 down`.

## Local recovery bundle

Create a local recovery bundle while the Compose stack is healthy:

```powershell
& .\scripts\compose_secura.ps1 backup
```

The bundle is stored under `%LOCALAPPDATA%\Secura\compose-runtime\backups` by default. It contains a PostgreSQL custom-format dump plus the active signing key, retained verification keys, demo bearer tokens (when present), and local root certificate. The output file and directory receive a current-user-only Windows ACL. This is sensitive, single-host demo recovery material; keep it out of source control and do not send it to another person.

Verify a bundle by restoring it into a uniquely named, disposable database in the local PostgreSQL container:

```powershell
& .\scripts\compose_secura.ps1 restore-check -BackupPath "$env:LOCALAPPDATA\Secura\compose-runtime\backups\secura-local-<timestamp>.zip"
```

The check validates every payload checksum, restores the dump, checks the Alembic state and core identity/document/authority/ledger/audit tables, reports row counts, then drops only the disposable database. It does not change the live `secura_demo` database. The backup and restore check must be run against a healthy local stack. It proves same-host dump integrity and restore into a disposable database, not offsite disaster recovery, encryption at rest, or cross-version migration.

The external epoch marker lives at `%LOCALAPPDATA%\Secura\compose-runtime\recovery-state\deployment-epoch.json`; the database dump does not contain it. The API compares this marker with `secura_deployment_state` at startup and on every request. A pending marker or any mismatch returns HTTP 503 with `RECOVERY_REQUIRED`, preventing a restored database from serving while its epoch is stale. The API sees the marker directory read-only. The one-shot recovery service has only the database network plus read-only signing-key access and protected recovery directories.

Run `& .\scripts\compose_secura.ps1 verify-recovery-gate` to check live HTTPS readiness (200), set a pending marker (503/`RECOVERY_REQUIRED`), restore the active marker, then verify readiness returns to 200. Run `& .\scripts\compose_secura.ps1 verify-recovery-epoch` to copy the database into a disposable PostgreSQL database and exercise the real recovery transition there. The December 4 run paired a database at epoch 1 with a newer external marker at epoch 2, verified fail-closed detection, advanced to epoch 3 while rotating every active principal credential, revoking 3,167 restored grants and four active shares, denying 132 pending/authorized operations, preserving ledger rows, and appending audit events. It then simulated another older database restore, confirmed the API gate rejects it, advanced to epoch 4, and verified a fresh grant can be issued after review. A marker older than the database is rejected. The live database and its epoch marker were not changed by this check.

After an operator restores a backup into the stopped local database, run `& .\scripts\compose_secura.ps1 advance-recovery-epoch -ConfirmRecovery`. This explicitly stops the API/gateway, marks recovery pending, rotates active principal tokens, invalidates every grant, denies pending/authorized operations, revokes active document shares, writes a protected credential artifact, and advances the external marker. The command leaves API/gateway stopped; review the artifact and restored state, issue only necessary new capabilities, then explicitly run `up`. The operator must separately compare the restored evidence against any trusted audit checkpoint before accepting writes. This is a same-host development recovery procedure: it does not provide offsite retention, encryption at rest, remote monotonic storage, production credential enrollment, or protection if a host administrator can replace both the database and marker.

## Verification and current limits

The December 4, 2026 local run passed Compose health checks for PostgreSQL, migrations, API, web, the NGINX admission hop, and Caddy. Using the exported CA with certificate verification, host-side requests returned 200 for `/ready`, NLIP discovery at `/nlip`, and `/`.

The admission hop uses a digest-pinned official NGINX image behind Caddy and is not host-published. It applies a 100-request/second per-source token rate with burst 200, 32 in-flight requests per source, 128 globally, and a 1 MiB request-body ceiling. Run `& .\scripts\compose_secura.ps1 verify-admission` to check the deployed static frontend shell/assets, flood 600 certificate-verified HTTPS readiness requests at concurrency 64, then send 96 slowly streamed invalid NLIP requests at concurrency 64, varying a spoofed client-IP header in both waves. The December 4, 2026 run returned 92 HTTP 200 and 508 HTTP 429 responses in the rate wave; the streamed request wave returned 57 HTTP 429 and 39 application-level 400 denials. Throttled responses used the stable JSON/`Retry-After: 1` contract, readiness recovered to 200, and forged client-IP values did not bypass the limits. Counts vary with timing and represent one local run.

This is evidence for one local Caddy/NGINX instance, not a distributed or public flood-resistance evaluation. NGINX in-memory limit zones reset on restart and are not shared across replicas. The December 4 `verify-global-admission` run used five evaluation containers with distinct source IPs verified from Docker network metadata, each holding 32 slow HTTPS requests through Caddy at a shared start time; 128 reached the application and 32 received the global-limit 429 contract. This verifies the configured shared ceiling for the local single instance. It does not establish distributed enforcement across replicas, production identity, or availability under larger floods. Public certificate issuance/rotation, offsite disaster recovery, external client interoperability, distributed rate/concurrency limits, and full ECMA-434 profile conformance remain open. Production use needs deployment-specific client identity, secret custody, monitoring, recovery, and operational review. See [NLIP conformance status](NLIP_CONFORMANCE.md) and the [hackathon master plan](SECURA_HACKATHON_MASTER_PLAN.md).