<div align="center">

# Secura

### Give AI agents room to act. Keep the authority yours.

**A protected-resource runtime for AI agents:** scope what an agent may do, review sensitive actions, and bind a durable outcome to the authority and resource state that were actually checked.

[![Tests](https://github.com/shobhit1kapoor/Secura/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shobhit1kapoor/Secura/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-167c72.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab.svg)](https://www.python.org/)

[Run the local demo](#run-the-demo) · [How it works](#how-it-works) · [Architecture](#architecture) · [Evaluation](#evaluation-and-evidence) · [Limitations](#scope-and-limitations)

</div>

<p align="center">
  <img src="docs/images/secura-landing.png" alt="Secura landing page introducing its agent security control plane" width="900">
</p>

<p align="center"><em>The console makes the security path visible: scoped authority → human review → verifiable evidence.</em></p>

---

## The short version

An agent can propose an action. It should not be able to silently turn that proposal into a sensitive effect.

Secura places an authenticated, policy-enforcing runtime between agent clients and protected resources. It checks the caller, the action, the resource, the authority chain, the applicable limits, the approval, and the resource's current state. For the local finance workflow, a payment is recorded only when the checks still hold at commit time. The resource update, budget/accounting changes, operation result, and audit evidence are persisted together in PostgreSQL.

Secura is the **project and operator console** in this repository. It also preserves and extends research components from SecureClaw. This is a derivative project: upstream attribution and the MIT license are retained. See [source provenance](docs/PROVENANCE.md) and [the paper-to-code map](docs/paper_to_code.md).

> **Demo safety:** all sample identities, invoices, destinations, balances, documents, and approval actions are synthetic. The demo does not connect to a bank, transfer funds, or send external messages. The local Compose deployment is for review and development, not a public production service.

## Run the demo

The quickest full-stack path uses Windows PowerShell and Docker Desktop with Linux containers. Docker Compose starts the React console, API, PostgreSQL database, migration job, admission proxy, and local HTTPS gateway.

From the repository directory:

```powershell
& .\scripts\compose_secura.ps1 up
```

On a **brand-new, empty database only**, create the synthetic principals and starter data:

```powershell
& .\scripts\compose_secura.ps1 seed-demo
```

The seeder refuses to run when principals already exist. It places local-only tokens and signing material under `%LOCALAPPDATA%\Secura\compose-runtime`, outside the checkout. The bootstrap creates a pending synthetic approval. On a seeded workspace, `up` also makes sure a pending approval exists so reviewers have something to inspect.

Open **[https://localhost:8443](https://localhost:8443)** and choose **Launch the interactive demo**. This starts a short-lived synthetic agent and approver session without asking the reviewer to copy a bearer token. The header can switch between those two roles. **Sign out** revokes both sessions. Tokens are random, last four hours, and only their SHA-256 digests are stored by the API. Demo access is confined to the configured `secura-demo` tenant and the local Compose configuration; it is disabled by default elsewhere.

The gateway uses a locally generated certificate authority. The `up` command prints the exported certificate path and SHA-256 fingerprint. Review that certificate and fingerprint before deciding whether to trust it in the Windows user certificate store:

```powershell
& .\scripts\compose_secura.ps1 trust-ca
```

If you do not trust the local CA, the browser may show a certificate warning. Do not bypass a warning blindly. For client scripts, use the exported CA bundle with normal certificate and hostname verification; Secura does not need TLS verification disabled.

To stop the stack while keeping its named database volume, run:

```powershell
& .\scripts\compose_secura.ps1 down
```

See [Local Secura deployment](docs/SECURA_COMPOSE.md) for setup, seed behavior, CA handling, isolated agent containers, recovery, and reproducible evaluation commands. The older Bash research demo has a separate setup in [docs/quickstart.md](docs/quickstart.md); it is not the same as the React/PostgreSQL product demo described above.

### What a reviewer can try

1. Launch the demo and inspect the pending invoice request, its exact amount and destination, bound resource versions, and effect digest.
2. Switch to **Agent** and confirm that approval access is denied for that role.
3. Switch back to **Approver**. Review or deny the synthetic request in the UI. The backend tests and dedicated API smoke cover approval, commit, receipt, and accounting behavior end to end.
4. Explore **Finance**, **Documents**, **Capabilities**, **Integrations**, **Identity**, **Operations**, and **Evidence** to see how authority, protected data, and recorded outcomes are represented.

The screenshots below are captured from the running local app with synthetic data:

<details>
<summary>Open the approval inbox screenshot</summary>

<p align="center">
  <img src="docs/images/secura-approval-inbox.png" alt="Secura approval inbox showing a synthetic $1,250 invoice with the exact effect, destination, versions, and approval controls" width="1000">
</p>

</details>

## The problem and the project boundary

Agent frameworks are designed to let models select tools and propose actions. A prompt, framework callback, or client-side confirmation is not a reliable authority boundary: clients may be buggy or compromised, requests may be replayed, permissions can be revoked after a proposal, and the resource may change before execution.

Secura addresses a narrower, testable problem: **how can a trusted service authorize and durably record a sensitive action against a protected resource when agents and their requests are not trusted?** Its security decision uses authenticated request fields, authoritative server-side state, and explicit policy. It does not inspect hidden model reasoning.

The current product demonstrates this with synthetic procurement and protected-document workflows. It is not a bank, a general-purpose identity provider, a hosted model, or a proof that every agent tool is safe. External integrations must state their own execution guarantees; wrapping an arbitrary remote tool does not make its side effects transactional.

## How it works

The core rule is: **a protected effect must match currently valid authority for the authenticated actor, exact action, and current resource dependencies at the commit ordering point.** The state change, consumption of shared authority, accounting updates, and durable result must succeed together or roll back together.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent client
    participant S as Secura API / NLIP boundary
    participant K as Secura authorization kernel
    participant H as Human approver
    participant D as PostgreSQL protected state
    participant V as Offline verifier

    A->>S: Prepare action with identity and idempotency key
    S->>K: Resolve actor, action, resource, and requested effect
    K->>D: Check tenant, signed capability, budget, and current versions
    D-->>K: Authoritative decision inputs
    K->>D: Persist awaiting-approval operation and audit event
    K-->>A: Return exact effect digest and operation ID
    H->>S: Approve or deny as a separate principal
    S->>K: Record decision for this operation
    A->>S: Commit the same operation
    S->>K: Re-check authority, approval, digest, expiry, and dependencies
    K->>D: Atomically update protected state, ledger, budget, receipt, and audit
    D-->>K: Commit or roll back
    K-->>A: Return persisted outcome and signed receipt
    V->>V: Verify receipt, checkpoint, and exported audit bundle offline
```

### Payment lifecycle

1. **Prepare:** the agent authenticates as an active tenant principal. Secura resolves the invoice and vendor from the database, selects a valid capability, checks its action/resource/budget scope, and binds the request to the exact amount, currency, destination, and resource versions.
2. **Review:** a separate approver authorizes or denies the persisted operation. The UI displays the resolved effect, not just model-supplied prose.
3. **Commit:** Secura locks and re-reads the relevant principal, approver, capability ancestry, budget, invoice, vendor, and accounts. A stale version, revoked or expired grant, changed destination, wrong digest, missing approval, or exhausted limit blocks the effect.
4. **Persist:** the synthetic invoice state, conserved authority usage, double-entry ledger postings, signed execution receipt, and audit event commit together. A repeated idempotency key returns the prior outcome instead of charging twice.

This workflow records a local accounting effect. A signed receipt proves what Secura committed in its synthetic protected-resource model; it does not prove a real-world bank transfer.

## Architecture

```mermaid
flowchart LR
    U[Operator in browser] -->|HTTPS| C[Caddy loopback gateway]
    A[Agent / MCP / framework client] -->|HTTPS + bearer identity| C
    C -->|Static assets| W[React console served by NGINX]
    C -->|API, NLIP, readiness| N[NGINX admission controls]
    N --> F[FastAPI identity, REST, NLIP and MCP-facing services]
    F --> K[Authorization and transaction kernel]
    K --> P[(PostgreSQL tenant state)]
    K --> R[Signed receipts and audit events]
    R --> O[Offline verifier / retained checkpoint]
```

The Docker stack publishes only loopback HTTPS. PostgreSQL and application services are on internal Docker networks and are not exposed as host ports. Caddy supplies local TLS and security headers; the NGINX admission hop applies request-size, rate, and concurrency controls before the API. Agent demo containers use a separate gateway-only network and do not receive database URLs or signing keys. See [the Compose guide](docs/SECURA_COMPOSE.md) for the exact controls and measured boundaries.

### Main components

| Component | Responsibility |
| --- | --- |
| `web/` | React + TypeScript operator console: overview, approvals, finance, operations, documents, capabilities, identity, integrations, and evidence. |
| `src/secura/api.py` | FastAPI REST and NLIP endpoints, authentication, request validation, and route-level role checks. |
| `src/secura/kernel.py` | Prepare, approve, commit, deny, and reversal lifecycle for protected financial operations. |
| `src/secura/capabilities.py` | Signed capability issuance, delegation, ancestry validation, budget reservation, revocation, and expiry checks. |
| `src/secura/documents.py`, `src/secura/document_teams.py` | Versioned protected documents, owner-defined projections, controlled sharing, bounded reads, and team membership checks. |
| `src/secura/audit.py`, `src/secura/signing.py` | Transactional audit-chain events, Ed25519 receipts/checkpoints, and public-key material for verification. |
| `src/secura/models.py`, `alembic/` | SQLAlchemy data model and versioned PostgreSQL schema migrations. |
| `integrations/`, `agent/` | Secura clients and deterministic reference, AG2, LangGraph, and MCP paths. |
| `deploy/secura/`, `docker-compose.secura-stack.yml` | Local TLS gateway, admission policy, isolated services, and reproducible Compose topology. |
| `experiments/`, `method_adapters/`, `scripts/`, `artifacts/` | Research adapters, deterministic evaluations, race/crash probes, reports, and verifier tooling. |

### Important data models

| Model | What it represents | Security significance |
| --- | --- | --- |
| `Principal` | Tenant-bound human, agent, or administrator identity. | Every protected request is resolved to an active identity and role; tenant ownership is part of resource lookups. |
| `CapabilityGrant` | Signed root or delegated authority with actions, resources, limit, expiry, and parent. | Authorization checks walk the live chain, enforce attenuation and conserved usage, and honor revocation/expiry. |
| `Operation` | A prepared protected effect and its state, dependency versions, amount, destination, and digest. | Approval is attached to a specific effect; commit revalidates dependencies before applying it. |
| `Invoice`, `Vendor`, `Budget`, `FinanceAccount` | Synthetic business resources and shared accounting limits/balances. | Tenant-scoped mutations and database checks preserve the demo's accounting invariants. |
| `ProtectedDocument`, versions, shares, teams | Versioned content metadata and exact, recipient-scoped disclosure paths. | Owner-defined field projections, bounded reads, membership, and signed disclosure receipts limit and record release. |
| `ExecutionReceipt`, `AuditEvent`, `EvidenceCheckpoint` | Signed operation outcome and tamper-evident history. | Independent tools can validate signatures and chain consistency; an external retained checkpoint is needed to detect rollback against an older valid history. |
| `DemoSession` | Short-lived demo-only agent or approver login. | Stores a token digest, binds a session to a principal/tenant/role, expires it, and supports revocation. It is not an admin identity. |

## Standards and agent ecosystem

Secura targets the NDSS SafeOSE '27 Open-Source AI Security Hackathon, primarily **Focus Area 03: Security functions at unified control points**. The core protected-action enforcement runs at a trusted tool/resource boundary; NLIP provides an interoperable message interface. Area 06, single-agent access control and cross-agent privilege delegation, is a closely related part of the implementation.

The [published hackathon criteria](https://safe-ose.github.io/hackathons.html#top) assign 10% to problem definition, 20% to ecosystem-grounded use, 30% to design and implementation, 25% to evaluation, and 15% to reproducibility and clarity. Secura maps to them as follows:

| Criterion | Secura contribution | Evidence and boundary |
| --- | --- | --- |
| Problem definition — 10% | Explicit trust boundary and protected-effect invariant. | [Master plan](docs/SECURA_HACKATHON_MASTER_PLAN.md), this README, and [ETHICS.md](ETHICS.md). |
| Ecosystem use — 20% | NLIP discovery and structured actions, plus HTTP/MCP and framework adapters. | [NLIP status](docs/NLIP_CONFORMANCE.md) documents tested behavior and open interoperability work. Secura does **not** claim full ECMA-430/431/434 conformance. |
| Design and implementation — 30% | Tenant-scoped API, authorization kernel, PostgreSQL transactions, approval UI, protected documents, and signed evidence. | Runnable Compose app, unit/integration tests, and deterministic agent adapters. |
| Evaluation — 25% | Core scenarios, control ablations, concurrency/revocation races, crash recovery, protocol vectors, and recorded performance lanes. | Reproduction steps and scope are in [deployment/evaluation docs](docs/SECURA_COMPOSE.md), [competitive review](docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md), and `artifacts/evaluation/`. Several broader/adaptive and cross-project comparisons remain open. |
| Reproducibility and clarity — 15% | Pinned local stack, setup instructions, screenshots, structured reports, signatures, and offline verification. | This repository is the runnable artifact. The author-recorded 3–5 minute demo video is a separate submission deliverable and is not included here yet. |

Secura advertises its application contract through `POST /nlip` and a versioned `secura-actions.v1` schema. The official Python NLIP client has completed certificate-verified discovery against the local gateway and received the advertised action catalog. Authenticated protected-action interoperability with that upstream client remains unverified because its transport interface currently lacks the required header hook. See [the NLIP conformance matrix](docs/NLIP_CONFORMANCE.md) for exact coverage; a successful discovery exchange is not a full standards-conformance claim.

## Evaluation and evidence

Run checks from the repository root. The CI workflow installs runtime, test, and optional AgentDojo adapter dependencies before running the offline suite.

```powershell
# Deterministic offline unit/regression suite
python -m pip install -r requirements.txt -r requirements-test.txt -r method_adapters/agentdojo/requirements.txt
python -m pip install -e .
python -m unittest discover -s tests -v

# Frontend type-check and production bundle
Push-Location web
npm ci
npm run build
Pop-Location

# After starting and seeding the local Compose stack
& .\scripts\compose_secura.ps1 api-smoke
& .\scripts\compose_secura.ps1 evaluate-core
& .\scripts\compose_secura.ps1 verify-agent-isolation
& .\scripts\compose_secura.ps1 framework-demos
```

The repository also includes focused scripts for competing payment requests, sibling-grant accounting, revocation/commit ordering, controlled process crashes, recovery gates, audit-bundle verification, admission limits, capability verification, and the official NLIP client. See `scripts/` and [the deployment guide](docs/SECURA_COMPOSE.md) before running database or recovery lanes; use the isolated/reproducible workflows they describe.

The currently published signed core report records **13/13 deterministic scenarios** for its recorded source fingerprint. Its report, signature, and public key are under [`artifacts/evaluation/`](artifacts/evaluation/); verify them with `scripts/verify_secura_evaluation.py`. The report also records throughput and end-to-end p95 measurements for serial and concurrent workloads. Its 50 ms concurrent p95 target was **not met**. Treat those numbers as results from the documented local environment, not as a service-level guarantee. The [master plan](docs/SECURA_HACKATHON_MASTER_PLAN.md) distinguishes measured results from uncompleted gates.

Current verification of the checkout includes the offline Python suite, frontend production build and lint, and live local Compose/API/browser flows. The README badge links to the latest CI workflow; check its current run before relying on the cross-platform result.

## Scope and limitations

Secura is an active research and engineering project, not a production financial service. Honest boundaries are part of the security design:

- The demo is local-only and synthetic. No payment rail is connected; an accounting entry is not a bank transfer.
- Only paths with a documented assurance profile inherit a particular execution guarantee. A best-effort remote tool call is not made atomic by Secura.
- NLIP behavior has targeted test vectors and a tested discovery path, but full ECMA-430/431/434 conformance is not claimed.
- The official NLIP client's authenticated protected-action interoperability, complete modality coverage, and broader independent-client interoperability remain open.
- The recorded evaluations are scoped to their stated scenarios and environments. They are not a complete reproduction of every benchmark paper or an apples-to-apples comparison of whole competing systems. Broader held-out/adaptive attacks, benign-utility studies, and fair direct competitor integrations remain open.
- The documented local throughput target is unmet. Multi-replica production quotas, public TLS operations, managed key custody, offsite recovery, remote audit witnessing, retention policy, and production incident operations need additional work.
- A reviewer-run local Compose demonstration is available; no public hosted demo is maintained. The author-recorded 3–5 minute pitch-and-demo video is not yet available.
- A strong local test run does not close the outstanding release, provenance, and independent-review gates listed in the [master plan](docs/SECURA_HACKATHON_MASTER_PLAN.md).

Do not use this project with real funds, real secrets, or an internet-exposed production workload without a separately reviewed deployment, threat model, and operational design.

## Repository map

| Path | Purpose |
| --- | --- |
| `src/secura/` | Product API, policy/capability logic, document sharing, ledger, evidence, and protocol handlers. |
| `web/` | React/TypeScript console. |
| `alembic/` | Database migrations. |
| `integrations/`, `agent/` | Client, MCP, AG2, and LangGraph integrations. |
| `tests/` | Offline tests, protocol vectors, and regression coverage. |
| `scripts/` | Demo orchestration, verification, evaluation, performance, concurrency, and recovery tools. |
| `experiments/`, `method_adapters/`, `rebuttal/` | Benchmark integrations and research evaluations. |
| `spec/`, `docs/` | Protocol contracts, architecture, deployment, reproducibility, limitations, and provenance. |
| `paper/` | Hackathon paper draft. |

## Documentation index

- [Local deployment and evaluation](docs/SECURA_COMPOSE.md)
- [Hackathon master plan and remaining gates](docs/SECURA_HACKATHON_MASTER_PLAN.md)
- [Submission draft](docs/SECURA_SUBMISSION_DRAFT.md)
- [NLIP conformance status](docs/NLIP_CONFORMANCE.md)
- [Threat, ethics, and use limitations](ETHICS.md)
- [Implementation provenance](docs/PROVENANCE.md)
- [Mechanism-to-code map](docs/paper_to_code.md)
- [Competitive review and comparison boundaries](docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md)
- [Agent integrations](docs/integrations.md)
- [Legacy research demo quickstart](docs/quickstart.md)

## Attribution and license

Secura builds on the SecureClaw research runtime by Yuhan Ma and Stefan Schmid. The upstream source is [ponyyuhan/SecureClaw](https://github.com/ponyyuhan/SecureClaw), and the research paper is [SecureClaw: Clawing Back Control of LLM Agents](https://openreview.net/forum?id=0omFi3ZiBf). The project retains upstream MIT licensing and attribution. Secura-specific code, product workflows, tests, and evaluations are described in the [provenance record](docs/PROVENANCE.md); the README does not imply that inherited mechanisms originated in Secura.

```bibtex
@inproceedings{ma2026secureclaw,
  title     = {SecureClaw: Clawing Back Control of LLM Agents},
  author    = {Ma, Yuhan and Schmid, Stefan},
  booktitle = {Advances in Neural Information Processing Systems},
  year      = {2026},
  url       = {https://openreview.net/forum?id=0omFi3ZiBf}
}
```

See [LICENSE](LICENSE), [CITATION.cff](CITATION.cff), and [third-party notices](experiments/THIRD_PARTY.md). Keep upstream and third-party license notices with redistributed components.
