# Secura submission draft — SafeOSE ’27

**Status: internal working draft, not submission-ready.** This draft organizes verified implementation and evaluation evidence into the hackathon’s Area 03 framing. It is not yet ACM-formatted, independently reviewed, or tied to a public source commit. Confirm the public author display name before submission; affiliation is optional and should be omitted unless required. Replace every claim here only when the corresponding retained artifact supports the change.

## Title

**Secura: Transaction-Bound Authorization for Protected Agent Operations at an NLIP Control Point**

**Author:** [confirm preferred public display name]  
**Affiliation:** Omitted pending author preference

## Abstract

Agents can hold valid delegated authority and still act on stale resources, race with revocation, repeat an operation after a lost response, or exceed a shared limit when sibling agents act concurrently. Secura is an NLIP-facing security function that mediates protected local operations through one authoritative PostgreSQL transaction. It combines scoped, attenuable capability ancestry with operation-specific approval, dependency freshness checks, shared-budget accounting, idempotent recovery, and signed outcome evidence. The central enforcement rule is that authorization is revalidated while the protected local effect and its accounting are serialized and committed together. A reproducible evaluation exercises NLIP and REST operations, official MCP and agent-framework paths, delegation, sibling-budget races, revocation ordering, crash recovery, disclosure projections, and signed synthetic payments. The latest signed deterministic lane passed 13 of 13 scenarios and committed 1,200 balanced synthetic payment flows. A 20-row effect-level comparison found that the Secura control rejected the tested stale-destination and changed-amount effects while four intentionally reduced controls executed those cases; this is a mechanism demonstration, not a population estimate. At 20 clients, measured full-flow p95 was about 1.30–1.48 s, above the current 50 ms target. The results support a bounded claim about mediated local state transitions, not arbitrary remote effects, full NLIP conformance, or production readiness. We describe the architecture, evidence, and limits to make the security boundary reproducible and reviewable.

## 1. Problem and scope

An agent can be correctly authenticated yet still perform an unsafe operation. A capability may be too broad, a resource may have changed after approval, two sibling agents may race for the same quota, or a caller may retry after the server committed but its response was lost. These cases are difficult to control when authorization checks and side effects are split across services or performed only when a tool call is first prepared.

Secura addresses one bounded setting: an NLIP-facing control point that mediates a protected mutation or data release whose authoritative state is held in Secura’s PostgreSQL database. The submission focuses on SafeOSE ’27 Focus Area 03, security functions at NLIP ingress, egress, and tool/model boundaries. Delegation and shared authority are mechanisms inside this one control point, rather than a second independent contribution. The official event page describes the focus areas, submission format, and evaluation criteria: [SafeOSE ’27 hackathon](https://safe-ose.github.io/hackathons.html#top).

**Research question.** Can one NLIP-facing runtime conserve hierarchical shared authority while binding authorization, current dependencies, and a local protected effect to a single serialized transaction, including under concurrency, revocation, and retry?

**Contribution.** Secura implements and evaluates this compositional transaction boundary. We do not claim that commit-time authorization, delegation, idempotency, revocation, signatures, or tool-call mediation are individually new. The evidence supports a concrete engineering claim: for the covered local operations, stale or unauthorized attempts do not produce the protected database effect, and committed outcomes can be reconciled and independently signature-checked.

## 2. Threat model and guarantee

### Adversary

We consider an authenticated but untrusted agent, a compromised or confused agent process, a malicious or stale request, concurrent sibling agents, retries after response loss, and process death around a database commit. An agent may try to reuse an operation, exceed a shared budget, act after grant or principal revocation, rely on a changed vendor/document version, or obtain fields outside an allowed projection. A caller may also present malformed or ambiguous NLIP envelopes.

The trusted computing base for the measured guarantee includes the Secura API/NLIP service, its PostgreSQL database and transaction/locking behavior, the trusted resource adapter, host/container configuration, and signing-key custody. The evaluation does not establish security against a compromised host, database superuser, stolen signing key, malicious administrator, vulnerabilities in the Python/PostgreSQL/TLS stack, or a remote system that is outside the transaction.

### Guarantee boundary

For operations marked `native_transactional`, Secura rechecks relevant authority and dependencies under the database transaction/locks that protect the local effect; usage accounting, the resource mutation, audit linkage, and outcome record commit or roll back together. A repeated idempotency key returns the saved result for the same operation instead of applying a second local effect. Signed receipts let a verifier check the outcome against retained public keys and exported evidence.

This guarantee does not make arbitrary remote effects atomic. Integrations are labeled `native_transactional`, `mediated_idempotent_remote`, `mediated_best_effort`, or `unmediated` according to their actual effect boundary. The payment demonstration updates a synthetic local accounting ledger; it does not move money through a bank. A data release controls monitored projections before delivery, but cannot recall plaintext after a recipient has observed it.

## 3. System design

Secura uses a shared enforcement kernel behind REST and an NLIP adapter. The reference deployment runs FastAPI, SQLAlchemy, Alembic, and PostgreSQL, with a React operator interface served behind a TLS gateway. Agent clients do not receive database credentials or signing-key material. Optional reference, AG2, and LangGraph tool clients run in isolated containers and reach Secura through the gateway.

### Authority and operation flow

An administrator issues a scoped root capability. An agent may attenuate it to a child scope, resource, action, purpose, time window, and quota; each child is checked against its signed ancestry. Sensitive operations have a prepare/approval/commit lifecycle. A separate approver can authorize a specific prepared operation. At commit, Secura locks and refreshes the relevant identity, capability ancestry, budget, resource, and dependency rows; it then revalidates expiry, revocation, scope, expected versions, approval, and idempotency before recording the protected effect.

Payment commits update the synthetic invoice state and balanced journal postings while consuming operation authority and shared budget in the same transaction. Reversals are separate authorized operations with their own records; they change only the local synthetic ledger. Document release uses immutable content versions, schema-aware field projections, recipient-bound shares, release quotas, and signed disclosure receipts. Same-key retries return the previously recorded release so a later document version does not silently change what was delivered.

### Protocol and evidence

The NLIP adapter implements the tested ECMA-430/431 envelope behaviors and `/nlip` route documented in `docs/NLIP_CONFORMANCE.md`, including case-insensitive field handling, collision rejection, token echo, control responses, body/depth bounds, and English-text fallback. The official Python client completed certificate-verified discovery, received 19 advertised actions, and round-tripped a conversation token. Its lack of a transport-header option prevented authenticated protected-action interoperability in that check. Secura therefore does **not** claim full NLIP or ECMA-434 security-profile conformance.

The evidence subsystem stores tamper-evident audit events and signed receipts/checkpoints. A separate verifier can validate exported signatures using public-key material without relying on the active signing secret. This establishes signature integrity for the tested artifacts; it does not prove the host or database was never compromised before evidence creation.

## 4. Implementation and reproducibility

The hardened local deployment comprises PostgreSQL, migrations, the API, static web client, and a Caddy TLS gateway. The database and application networks are isolated; only loopback HTTPS is published on the tested Windows Docker Desktop deployment. Credentials and signing material are generated outside the source checkout. Reference/AG2/LangGraph agent containers are non-root, read-only, without Linux capabilities, and on a gateway-only network. This is local deployment evidence, not a claim of production operations or remote resilience.

A clean Windows Docker Compose installation used a fresh database and completed migrations, readiness checks, web delivery, and the PostgreSQL smoke flow. A separate WSL2 Compose run also passed, but reused the host-generated runtime credentials and key. The official NLIP client check was pinned to `nlip-project/nlip_client` commit `b91edb72a387882ecdc912d5949e707d4727b203`. The clean-install record is `docs/clean_install_smoke_20261204.json`; deployment instructions are in `docs/SECURA_COMPOSE.md`.

The signed evaluation report is retained under `%LOCALAPPDATA%\Secura\compose-runtime\evaluation-reports\reports` and published with its detached signature and public key under `artifacts/evaluation/`. Its filename is `secura-core-20261204T201121.502871+0000-e4b4b633.json`, SHA-256 is `539665eed98754f7c184eb8a741cc786066dbb22626adab7799477fe887d9995`, and its Ed25519 signature verifies with key ID `5353affa3ada7374c1a5ea6487d0f99f`. The source fingerprint is `6fa3a4aeda935b0d9107dde3e1679ee08bb1e77490abdfab4eb7b0f623efd610`. The repository test run completed with 154 passed, 4 skipped, and 40 subtests passed; the skipped tests are Windows-inapplicable Bash launcher tests. These numbers identify one retained run and must not be presented as repeated independent samples.

## 5. Evaluation

### Security and recovery scenarios

The December 4 signed core lane passed all 13 configured scenarios. Coverage includes REST/NLIP and MCP paths, delegated agent operations, approval separation, shared-budget and sibling-authority races, revocation/commit orderings, payment and disclosure process-crash windows, audit-anchor checks, and deterministic load lanes. The API smoke plants `SYNTHETIC-SECRET` and checks it is absent from tested document metadata, REST/NLIP releases, share metadata/receipts/retrieval, version history, and signed audit export. Logs, MCP/UI routes, and other resource families do not yet have equivalent broad disclosure-canary coverage.

Two finite-state models complement the implementation schedules: the payment/concurrency model explored 823,009 generated and 201,360 distinct states, and the disclosure model explored 61,683 generated and 8,636 distinct states, with no modeled invariant violations. Both models abstract transaction/locking behavior; neither proves PostgreSQL, Python, cryptographic primitives, or host behavior correct.

### Effect-level control comparison

The retained deterministic control lab covers five controls and four cases each (20 rows): benign local effects, a stale vendor destination, a changed amount, and revocation. Secura allowed all five tested benign effects and denied the tested stale-destination and changed-amount effects. Four reduced controls executed those two stale-effect cases; the freshness ablation also failed the tested revocation case, and the three controls without commit-time authorization executed their tested revoked operation. These outcomes illustrate which checks matter in the selected paths. The sample is deliberately small, deterministic, and Secura-authored; it is not a statistical false-accept estimate or an independently reproduced competitor comparison.

### Runtime cost

Each benchmark repetition measured 40 synthetic payment flows with 20 clients for the concurrent cases. Every flow separately prepared, approved, and committed through the certificate-verified gateway; fixture creation and final verification were outside the measured interval. The evaluator checked every invoice effect, balanced journal entry, grant and budget spend, and receipt signature.

| Workload | Median throughput | Median per-run full-flow p95 | Interpretation |
| --- | ---: | ---: | --- |
| Serial control | 11.546 effects/s | 100.756 ms | Single-client reference |
| 20 clients, shared grant | 16.702 effects/s | 1,463.093 ms | One root grant and shared tenant budget |
| 20 clients, per-worker grants | 17.359 effects/s | 1,294.873 ms | Separate worker grants; tenant budget and accounts remain shared |

The concurrent p95 target of 50 ms was not met. The lock diagnostic collected 312 PostgreSQL samples and recorded 10,654 blocked-backend observations with no sampler errors. These are polling observations, not lock durations, and polling adds load. The current report does not include confidence intervals, broad benign task completion, live-model behavior, or adaptive/held-out attacks.

### External comparisons and interpretation

Commit-time authorization and sink-side enforcement are direct prior art; Secura does not claim those ideas as new. [Commit-Time Authorization (CTA)](https://arxiv.org/abs/2607.10487) studies current justification for exact effects at commit, and [ACLE-MCP](https://arxiv.org/abs/2609.02690) binds remote MCP execution to attested workload state with an invocation-scoped capability lease. Their system boundaries differ from Secura’s local transactional resource model. Pinned execution evidence for [NLIP-Warrant](https://github.com/onepolymath/nlip-warrant) and [Tether](https://github.com/KSMubasshir/tether) is recorded in `docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md`; their project-provided suites and demos were run at recorded commits, but their threat models and effect boundaries differ from Secura’s local transaction. These results provide protocol and evaluation context, not an apples-to-apples superiority claim. Maris, Guard-NLIP, State Integrity, ProvGate, and NLIP Receipts provide relevant adjacent implementations for privacy flow, control-point security, state integrity, provenance, and evidence. Secura’s novelty must remain a falsifiable question about the composition of shared authority, dependency revalidation, local effect serialization, retry/recovery, and verifiable evidence; it must not claim novelty for any one of those primitives.

## 6. Limitations and remaining work

The current artifact is not ready to submit as the final paper or public release. Remaining work includes:

1. The public repository starts with a fresh `main` history because the original Secura `.git` history was not present in this checkout. Preserve that limitation. The redacted signed report and verification materials are now published under `artifacts/evaluation/`; the report's source fingerprint matches the evaluated runtime/integration/scenario source set, although original Secura commit ancestry cannot be recovered.
2. Complete authenticated independent NLIP-client interoperability and document the precise supported standard profile; the current discovery/token check is not a full conformance test.
3. Expand disclosure canaries across application logs, MCP, UI, and all sensitive resource families.
4. Add held-out and adaptive attack cases, larger benign utility studies, repeated-run uncertainty, and a fair effect-level comparison with aligned semantics. Report false accepts, false blocks, task completion, approval burden, and latency with denominators.
5. Verify the full operator UI flows, including denied, stale, expired, and recovery paths, using a trusted local certificate setup. The current in-app browser did not trust the local development CA, so that pass stopped at the browser privacy warning.
6. Finish the ACM formatting, author metadata, bibliography, page-limit/render review, and author-recorded 3–5-minute video. Then perform a final release audit so the video, paper, raw evaluation artifacts, and published commit all refer to the same source fingerprint and release.

The current implementation is a substantial working prototype and the evaluation is reproducible for the covered local environment. It is not a hosted production service, managed-key deployment, multi-region system, or general-purpose transaction manager for remote tools. These boundaries are part of the result, not implied future guarantees.

## 7. Conclusion

Secura turns agent authorization into a transaction-bound decision for a specific class of protected local effects. Its implementation combines delegated authority, current-state checks, budgets, approvals, idempotent recovery, and signed evidence around the same database boundary. The retained results show the covered scenarios working and also reveal measurable latency, incomplete interoperability, and important evaluation gaps. A final submission should make this narrow guarantee easy to reproduce and judge, while using broader experiments to determine whether the composition provides an advantage over existing control-point and delegation systems.

## References and artifact links to finalize

- SafeOSE ’27 official hackathon page and evaluation rubric: https://safe-ose.github.io/hackathons.html#top
- Ecma International. 2025. *ECMA-430: Natural Language Interaction Protocol*, 1st ed. https://ecma-international.org/publications-and-standards/standards/ecma-430/
- Ecma International. 2025. *ECMA-431: Binding of the Natural Language Interaction Protocol (NLIP) over HTTP/HTTPS*, 1st ed. https://ecma-international.org/publications-and-standards/standards/ecma-431/
- Ecma International. 2025. *ECMA-434: Security profiles for Natural Language Interaction Protocol (NLIP)*, 1st ed. https://ecma-international.org/publications-and-standards/standards/ecma-434/
- Santos-Grueiro, Igor. 2026. “Temporary Authority, Permanent Effects: Commit-Time Authorization for LLM Agents.” arXiv:2607.10487, v2. https://arxiv.org/abs/2607.10487
- Ding, Zhiyang, Yang Luo, Guangpu Chen, Qingni Shen, and Zhonghai Wu. 2026. “ACLE-MCP: Attested Capability Leases for Execution-Time Trust in Remote LLM Tool Use.” arXiv:2609.02690. https://arxiv.org/abs/2609.02690
- Secura NLIP conformance matrix: `docs/NLIP_CONFORMANCE.md`
- Secura deployment and signed evaluation record: `docs/SECURA_COMPOSE.md`
- Secura hackathon master plan: `docs/SECURA_HACKATHON_MASTER_PLAN.md`
- Pinned competitor review and reproduction notes: `docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md`
- Convert these references to the required ACM bibliography style and add the canonical Secura release citation after repository provenance is recovered.
