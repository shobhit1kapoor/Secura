# Secura: complete product and research implementation plan

Status: active implementation. This master plan remains the target; completed slices are recorded below without reducing the remaining scope.

### Implementation status (December 5, 2026)

- **Judge onboarding (December 5):** the loopback Compose stack can mint random, four-hour, database-tracked demo sessions for the synthetic Procurement Agent and Demo Approver. Each is bound to its existing principal and current role; only token digests are stored, sign-out revokes both, and the UI can switch between them without exposing admin access. Fresh bootstrap seeds one pending invoice request so judges can review the approval flow. The unauthenticated session-creation route is disabled unless the operator deliberately enables it for the synthetic tenant. This is for isolated local demonstration, not for deployments containing real tenant data.

- **Submission draft (December 4, 2026):** `docs/SECURA_SUBMISSION_DRAFT.md` now organizes the verified Area 03 contribution, threat model, architecture, signed evaluation, reproducibility details, and explicit limitations into a paper draft. The new public repository is `https://github.com/shobhit1kapoor/Secura`, initialized at commit `3b7c5ffd4b72fa52a2abb049354d17dc78236a2f`; original Secura Git ancestry remains unavailable. The draft is not ACM-formatted or ready to submit: final author metadata, full bibliography, page-limit/render review, and author video remain outstanding. The signed raw report and public verifier material are now included in the repository.

- **Latest verified evidence (December 4, 2026):** signed report `secura-core-20261204T201121.502871+0000-e4b4b633.json` passes 13/13 scenarios. Signature verification succeeds with retained key `5353affa3ada7374c1a5ea6487d0f99f`; report SHA-256 is `539665eed98754f7c184eb8a741cc786066dbb22626adab7799477fe887d9995`, and the current source fingerprint matches at `6fa3a4aeda935b0d9107dde3e1679ee08bb1e77490abdfab4eb7b0f623efd610`. The signed raw report, signature, and public key are published under `artifacts/evaluation/`. The full lane covers API/NLIP, official MCP, two-agent delegation, effect controls, shared-budget/sibling authority races, revocation, payment/disclosure crash recovery, and 1,200 signed balanced synthetic commits. Median throughput/full-flow p95: serial 11.546 effects/s / 100.756 ms; 20-client shared grant 16.702 effects/s / 1,463.093 ms; per-worker grants 17.359 effects/s / 1,294.873 ms. The 50 ms concurrent p95 target remains unmet. The lock diagnostic sampled 316 times and observed 10,893 blocked-backend observations; counts are not lock durations. Benchmark scope and limitations are in `docs/SECURA_COMPOSE.md`.
- **Disclosure canary expansion (December 4):** the PostgreSQL smoke now plants `SYNTHETIC-SECRET` and asserts it is absent from document-creation metadata, REST catalogs/releases, NLIP releases, share metadata/receipts/retrieval, version history, and signed audit export. The focused API scenario and the refreshed 13-scenario evaluation both pass. This strengthens REST/NLIP document evidence; application logs, MCP/UI routes, and other protected resource families still need explicit cross-channel checks.
- **Comparative-evaluation inventory:** the repository already contains AgentDojo, ASB, AgentLeak, Progent and CaMeL runner/adaptation source and a competitor review. Those research paths lack retained results in this checkout and target prompt-injection or information-flow outcomes rather than Secura's protected-resource transaction claim. Do not use their presence as comparative evidence; fetch their pinned dependencies and run only after the Secura effect-level baseline protocol is aligned, with explicit semantic differences.
- **Pinned competitor evidence (December 4, 2026):** NLIP-Warrant (`b1f3a1064a5dfa296d5a2ab6b170b747f6c23fea`) passed its pinned 138-test suite, official 500-trial-per-cell attack harness and 2,000-iteration microbenchmark; Tether (`1cf55e3e8892a1a17d8156608d78f17a15fb05fa`) passed 313 tests and its official quick evaluation. Both deterministic demos also ran successfully. Captured outputs, run conditions, and boundaries are in `docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md`. Tether's demonstration is a direct warning against overclaiming: its independent-ledger baseline posts $850 against an $800 delegated budget, while its own shared-budget authority refuses the second charge and posts $450. Warrant's 12-case demo clearly exercises signed delegation, proof, replay, caveat tampering, budget, expiry and revocation; its reproduced attack harness reports the explicitly labeled in-bound misuse residual succeeds against all seven tested defenses. Tether's quick smoke also exposes the witness boundary: isolated log forks without external receipts were not detected, while peer receipts/checkpoints detected them. These are successful pinned project-run reproductions, not reproductions of the complete published evaluation or an apples-to-apples comparison against Secura. Tether uses quota escrow across separate owners; Warrant's pinned `SpendLedger` is process-local. Secura still needs a native, fair comparison that focuses on its intended single protected-resource transaction semantics, and it must not claim either rival lacks properties outside its model.

- **Deployment slice:** a pinned, hardened local Docker Compose deployment now builds and starts PostgreSQL, migrations, the API, static web application, and a Caddy TLS gateway. Database credentials and signing material are generated outside the OneDrive checkout. Only loopback HTTPS is published; the API/web are not host-published, and the database and application networks are isolated. Host-side certificate-verified checks returned 200 for `/ready`, NLIP discovery at `/nlip`, and the web root. The Caddy boundary now sends a restrictive Content Security Policy, anti-framing and MIME-sniffing headers, browser permission limits, and no-referrer policy; the live browser traversed Finance, Documents, Capabilities, and Evidence with no console errors or failed responses. A reference agent profile now reaches the API only through certificate-verified HTTPS to the Caddy gateway on a dedicated internal network; its runtime has no API/web/database DNS access, database/signing-key mounts, default route, or public internet route, and it runs unprivileged with no Linux capabilities and a read-only root filesystem. The reproducible container probe passes all 13 checks. Pinned AG2 1.4.0 and LangGraph 1.2.25 demo containers now use the same gateway-only network and secret boundary. Each registers nine Secura tools with no approval/admin function, completes a live invoice read, and passes all 13 isolation checks. Their full dependency versions are locked. These are deterministic tool-call demonstrations without a hosted model; model hosting and additional framework runtimes remain open. The separate official Python NLIP client at pinned commit `b91edb72a387882ecdc912d5949e707d4727b203` now completes certificate-verified discovery through the local gateway, receives all 19 actions, and round-trips a conversation token; its lack of HTTP header injection leaves authenticated protected-action interoperability open. This is local development evidence only. A digest-pinned NGINX admission hop behind Caddy applies per-source rate and connection limits plus a global connection cap; the latest 600-request HTTPS rate wave blocked 284 and passed 316, and a 96-request streamed-upload wave blocked 32 at the per-source connection ceiling, resisted spoofed source-IP headers, and recovered to 200. A December 4 five-client HTTPS wave held 160 streamed requests concurrently across five distinct Compose source addresses (verified from Docker network metadata): 128 reached the application and 32 were rejected by the shared global cap. This verifies the local single-instance limiter; production DNS/CA operations, distributed quotas/rate limits across replicas, recovery epochs, automated retention/offsite backup, and production agent orchestration remain open. A protected same-host recovery bundle now includes the database and signing material; the Dec 3 local restore check successfully restored into a disposable PostgreSQL database and verified Alembic state plus principals, documents, grants, ledger, and audit records without changing the live database. The external recovery marker is excluded from database dumps, and the API returns 503 when the marker is pending or mismatched. Live HTTPS verification observed 200 → 503/RECOVERY_REQUIRED → 200. A disposable stale-snapshot recovery probe advanced DB epoch 1 against external epoch 2 to epoch 3, rotated all principal credentials, revoked restored grants/shares, denied pending operations, and preserved ledger rows; a second rollback check advanced to epoch 4. The protected activation command leaves the API stopped and requires explicit review/re-granting. This is local single-host recovery evidence, not offsite/remote monotonic protection.

- **Phase 6 agent-container slice (December 4):** the reference, AG2 1.4.0, and LangGraph 1.2.25 clients each run in a separate non-root, read-only, capability-free Compose service attached only to the internal network shared with Caddy. Each has only the agent bearer and public CA secrets; none can resolve API/web/PostgreSQL, mount database/signing material, route to a public IP, or obtain a default network route. All 13 checks pass for all three images. The AG2 and LangGraph runners each register nine Secura tools, expose no approval/admin function, and complete a live authorized invoice read through the respective framework. Full package versions are locked. These are deterministic tool-call demonstrations without a hosted model; model hosting and additional framework runtimes remain open. The separate official Python NLIP client at pinned commit `b91edb72a387882ecdc912d5949e707d4727b203` now completes certificate-verified discovery through the local gateway, receives all 19 actions, and round-trips a conversation token; its lack of HTTP header injection leaves authenticated protected-action interoperability open.
- **Phase 0 (December 4 update):** the upstream SecureClaw MIT notice is retained as root `LICENSE`. The README and `docs/PROVENANCE.md` document attribution, while `docs/provenance_snapshot_20261204.json` maps 219 upstream-tracked paths against the current snapshot (213 identical after text newline normalization, 6 modified, 155 current-only, none missing). This comparison is content evidence, not authorship or Git ancestry. Windows SQLite fixtures use in-memory databases, Bash-only launcher tests skip on Windows, and optional adapter tests use standard `unittest` skips. With AG2, LangGraph, and AgentDojo extras installed, the repository-prescribed command passes: 146 tests with 4 Windows-only skips. All four Bash launcher tests also pass in the pinned Linux Python container. Pytest reports 154 passed, 4 skipped, and 40 subtests. A new public `main` history was initialized from this checkout at `3b7c5ffd4b72fa52a2abb049354d17dc78236a2f` because original `.git` metadata was absent; it records the publication snapshot but cannot recover original Secura commit ancestry or authorship. The latest report fingerprint covers the evaluated runtime/integration/scenario source set; the updated evaluator redacts captured credentials, and the signed raw run is published.
- **Phase 1:** payment-effect digest binding, tenant scoping, resource versions, approval gating, currency binding, budget bounds, idempotency, transactional finance-account mutation and explicit reversal now have executable implementations. Payments debit accounts payable and credit operating cash; authorized reversals debit cash and credit payables. Each is a distinct operation, journal entry and signed receipt. A reversal requires a committed source payment with a valid signature, separate `invoice.reverse` authority and operator approval; it marks the invoice reversed, returns the net budget exposure, and cannot be reused to pay or reversed twice. The reversal is explicitly limited to Secura's synthetic local accounting model; it does not claw back a bank transfer. A tenant opening journal seeds cash, invoice expense, payables and equity; append-only PostgreSQL triggers reject journal edits, while deferred database checks reconcile every journal and account balance at commit. Commit locks the active agent, approver, budget, invoice, vendor and currency-matched accounts before revalidation. Twenty-four focused kernel checks cover the account/posting invariants, low-cash/currency denial and the full reversal lifecycle. PostgreSQL REST/NLIP smoke and the two-agent budget race pass. The PostgreSQL process-crash harness covers rollback before commit and a lost response after commit; its evidence is limited to those controlled payment paths. The new finite TLA+ model checks two sibling grants racing for a shared tenant cap along with version changes, revocation, expiry, tampering, process restart and single-effect retry. It complements the code-level schedules but abstracts away PostgreSQL and Python behavior. The complete concurrency/recovery contract and invariants S01-S09 remain open.
- **Phase 2:** the synthetic finance application now supports an administrator-managed vendor registry and invoice creation through REST and the Finance console. Vendor changes use expected-version checks, so an already-prepared payment is denied after its vendor destination changes. Vendor/invoice creation is idempotent; invoice creation posts debit expense/credit payables in the same transaction as the resource and audit event. Append-only tenant-scoped invoice-link rows map invoice, payment, and reversal journal entries to their resource; PostgreSQL rejects missing links, changed links, and journal kinds that disagree with the protected action. The invoice payment path spans PostgreSQL, FastAPI, the official NLIP SDK/server session interface, and a React operator console. The HTTP/NLIP PostgreSQL smoke exercises management, idempotent retries (including vendor create replay after later edits), stale destination edits, balanced accounting, delegated payment, separate approver decision, commit, and child revocation. A mock-backed Playwright browser flow covers vendor and invoice creation on desktop and mobile; real backend behavior is separately exercised against PostgreSQL. Wider protocol/interoperability evidence remains open.
- **Phase 3:** the first signed hierarchical capability path is implemented: admin root issuance, agent attenuation, ancestry/signature checks, budget reservation and consumption, expiry/revocation checks, and UI management. An append-only public-key registry supports historical claim verification after active signer rotation; a standalone verifier checks exports using only public material. A local rotation-preparation command creates a distinct key without replacing the configured key, records its public key, and prints explicit activation/retirement guidance; an isolated subprocess test verifies key collision refusal, unchanged active configuration, old receipt/grant verification, and both retained public keys after rotation. This is not a managed KMS or a compromise-revocation protocol. The PostgreSQL race harness ran 10 schedules of two separately approved commits against one shared capability and tenant budget; each run admitted one $70 effect, denied the second, and left one ledger row and receipt. A sibling-grant race harness initially exposed a lost update: after waiting for the parent row lock, a session reused its pre-lock ORM identity and overwrote the other sibling's parent spend. The chain-lock query now refreshes locked grant rows; 10 PostgreSQL schedules then passed with both sibling payments committed, each child charged $40, the shared parent at $80 spent/$20 reserved, and balanced accounting. A revocation-versus-commit harness confirmed both linearized outcomes against PostgreSQL lock waits: revocation winning denies the waiting commit with zero effects; commit winning persists exactly one payment before revocation completes. The same harness held a grant row lock past expiration and verified the waiting commit reads fresh database time after lock acquisition and denies without effects. A separate process-death harness confirms pre-commit rollback and post-commit same-operation recovery for synthetic payments, including exact single journal/receipt counts and reconciled balances. Broader crash/recovery, managed key custody/retirement, and additional clock-boundary tests remain open.
- **Phase 4 (versioned access and sharing slice):** tenant-scoped protected documents are stored as immutable, content-digest-bound versions with resource-owner-defined projection allowlists. PostgreSQL rejects update/delete of version rows; owner/admin version creation uses a row lock plus expected-version compare-and-swap. A signed `DOCUMENT_READ` capability has its own conserved release quota, separate from USD payment authority. REST and NLIP releases require an active scoped grant, serialize against the principal/document, persist an idempotent exact projection, charge before response, and create an Ed25519 disclosure receipt binding tenant, principal, document version, grant ancestry, exposed fields, and projection digest. Same-key replay resolves the exact previously disclosed version after later publication. Admin UI creates documents, publishes versions, and displays metadata/digests without returning source content in history responses. Agent UI prepares, reviews, commits, receives, retrieves, verifies, exports, and revokes exact-version document shares. A `document.share` capability spends one conserved share unit at commit; prepare binds recipient, exact immutable version/digest, a narrowed field subset, read limit, and expiry. Commit rejects stale head versions and inactive recipients. Authenticated retrieval is recipient-only, revalidates share signature, issuer identity and live capability ancestry, pins old versions across later publication, persists a bounded idempotent read, and returns an Ed25519 receipt binding the effective grant chain. REST and NLIP share actions use the same service functions. Tenant-scoped document teams now add a live membership condition alongside capability checks for discovery, release, share preparation/commit, and retrieval. Admin UI creates teams, grants/removes agent membership, promotes managers, and assigns document boundaries. Team rows act as the serialization point for membership changes and team-scoped access; requests lock team, document, and share rows in a consistent order. Membership removal and team reassignment revoke affected pending/committed shares transactionally and append audit events; re-adding a member does not restore revoked shares. PostgreSQL smoke races share preparation against membership revocation and proves either preparation is denied or the resulting share is revoked, closing the prepare-after-revoke resurrection window. `scripts/crash_secura_disclosure.py` also exercises plaintext release process death before and after transaction commit: pre-commit death rolls back the disclosure, quota charge and audit event; post-commit death followed by same-key retry returns the exact signed projection without a second charge. The broader smoke also proves omission of planted restricted fields, stale-write rejection, trigger-enforced immutability, original-version replay, new-version release, cross-transport release, named-recipient exact-version sharing, field narrowing, same-key retrieval replay, one-success/one-denial concurrent retrieval at the read limit, revocation, team outsider denial, membership revocation, non-resurrection after re-add, and independent signature verification. Broader arbitrary-resource adapters, database encryption/retention policy, browser administrator/share workflow inspection, crash coverage for remaining workflows, and disclosure-channel controls remain open; this slice does not claim to prevent an authorized recipient from copying plaintext after release.
- **Phase 5 (evidence and rollback-aware audit slice):** committed payments keep their Ed25519 outcome receipts. Preparation, approval, denial, commit, capability issuance/delegation/revocation, document disclosure, and checkpoint creation append tenant-scoped, sequence-serialized hash-chain events in the same transaction as the protected mutation. Admin REST endpoints export the complete event prefix and linked signed checkpoints; the browser and standalone verifier check event continuity, signatures, checkpoint links, and operation evidence. `scripts/anchor_audit_bundle.py` now retains an independently trusted latest checkpoint outside the database; `scripts/verify_audit_bundle.py --trusted-anchor` accepts only an anchored descendant and rejects rollback, forks, tenant mismatch, invalid signatures, and untrusted key changes. The updater will not overwrite a retained anchor after an older or forked export, and its tests exercise the command-line flow. Existing demo data is explicitly marked at audit-chain activation; events are not backfilled. Production remote witness service, organization-managed external storage, public-key lifecycle and approval procedure, pagination above preview caps, admin browser verification, and protection against a host administrator replacing both trust anchor and database remain open.
- **Phases 6-10 (partial; release gates remain open):** Phase 6 has live MCP, AG2, LangGraph, and reference-agent paths through the shared API/kernel, plus protocol vectors; full NLIP profile conformance remains open; certificate-verified discovery with the pinned official client now passes, while its authenticated protected-action path remains open. Phase 7 has a working React console across Finance, Documents, Capabilities, Identity, Integrations, and Evidence, with selected live browser flows verified. The December 4 browser audit fixed low-contrast text, blank table headers, keyboard access to horizontal table regions, and the narrow-screen Approvals layout. Axe reports zero violations across login, all nine admin views at desktop and 390 px, and agent Approvals at 390 px (20 states); all nine views at both widths and agent Approvals have no horizontal page overflow or browser runtime errors. Role-aware approval access and the mobile menu path are also verified. Manual keyboard-only and screen-reader review, remaining operation coverage, and live-update review remain open. Phase 8 has hardened local Compose/TLS, isolated agents, same-host backup/restore, locked runtime dependencies, and a local NGINX admission tier with reproduced per-source HTTPS rate and concurrency floods plus recovery; a five-client 160-request HTTPS wave verified its shared global cap. Offsite retention, remote monotonic recovery protection, distributed production quotas, and operational review remain open. Phase 9 has a 13-scenario signed core evaluation, a signed four-case effect-control comparison across five controls, repeatable local latency lanes, and bounded payment-commit and document-disclosure TLA+ models (823,009/201,360 and 61,683/8,636 generated/distinct states, respectively, with no violations); held-out/adaptive attacks, broad benign utility, live models, and direct competitor integration comparisons remain open. The performance targets in Section 21 are still unmet. Phase 10 has started with provenance/license documentation, clean dependency installation, full test runs, a production frontend build, and a freshly signed evaluation report. Independent review, recovered commit history, a release package, author video, and final release audit remain open.
- **NLIP standards progress:** the ingress now canonicalizes case-insensitive ECMA-430 envelope/submessage field names, rejects collisions and unsupported envelope keys, bounds JSON size/depth, echoes token submessages, responds correctly to control messages, supports English-text replies, and exposes the ECMA-431 `/nlip` endpoint alongside a compatibility slash route. Discovery advertises `secura-actions.v1` and its protocol surface. The versioned raw-wire vectors are in `tests/vectors/nlip/ecma430_431_wire_vectors.json`. The local Compose TLS gateway now passes certificate-verified host-side checks for readiness and NLIP discovery. See `docs/NLIP_CONFORMANCE.md`; full protocol/security-profile conformance is explicitly not claimed. Production TLS operations, distributed/production client throttling, complete modalities, security disclosure process, authenticated independent-client interoperability, and complete modality support remain open.

Competitive review update: the plan records CommitGuard (arXiv:2607.10487) and ACLE-MCP (arXiv:2609.02690) as directly relevant 2026 prior art. The December 3, 2026 review of ten public SafeOSE '27 artifacts is documented in [COMPETITIVE_REVIEW_SAFE_OSE_2027.md](COMPETITIVE_REVIEW_SAFE_OSE_2027.md). It identifies Tether and NLIP-Warrant as the closest Area 06 comparisons, and State Integrity, ProvGate, Maris, Guard-NLIP, and NLIP Receipts as high bars in adjacent Area 03 problems. The novelty question remains falsifiable and narrow: compositional conservation across shared budgets, protected effects, mandatory dependencies, revocation/concurrency/recovery. Any external vulnerability claim still requires evidence from a pinned real execution path. Use the hackathon's published weights and reproducibility requirements to choose a single primary area and run task-appropriate competitor comparisons; do not equate different threat models. A machine-readable resource assurance-profile catalog is exposed over NLIP discovery and REST; the operator-facing Integrations, Identity, and Capabilities views are implemented and the Capabilities view has been browser verified. The visible-preview browser flow now verifies an authorized committed payment receipt and document projection; named-recipient document sharing is also confirmed end to end, including independent signatures for the recipient-bound read.

Current local evidence (December 3, 2026): PostgreSQL is at Alembic head `ed5ca901742b`; `alembic check` reports no model drift; 25 focused kernel/key-rotation tests pass; three MCP bridge tests pass against official SDK 2.3.0; five focused adapter/shared-client tests pass in an isolated AG2 1.4.0 environment; and four pass in an isolated LangGraph 1.2.25 environment. The AG2 test constructs an actual framework `Agent`, checks its nine registered tools and timeout/schema metadata, and exercises the prepared-payment function through the registered tool model with a fake API client. The LangGraph test invokes a prepared-payment call through `ToolNode` inside a compiled `StateGraph`; both framework suites verify no approval tool is exposed. The PostgreSQL REST/NLIP smoke passes admin vendor/invoice management, idempotent create retries, expected-version vendor edits, stale payment rejection, tenant authorization, invoice-linked balanced journal postings, append-only invoice provenance links, database rejection of missing/mutated/action-mismatched journal links, immutable document creation/version publication, exact-version sharing, team membership and revocation races, offline payment and reversal receipt verification, finance account/journal API isolation, cash/payable/net-budget reconciliation, append-only journal enforcement, rejection of direct balance tampering, audit export/offline tamper rejection, and payment authority conservation. `scripts/smoke_secura_mcp.py` passed against the live PostgreSQL API through a separate MCP stdio client process: it proved agent-scoped invoice discovery, prepare, pre-approval commit denial without state changes, separate approver REST approval, commit through MCP, status and receipt retrieval, signed receipt verification, and balanced persisted accounting. The separate two-agent payment race passed with one authorized commit, one budget denial, and reconciled cash/payable balances. `scripts/race_secura_sibling_grants.py` caught a stale-identity lost update in shared parent-grant counters; after refreshing locked grant rows, all 10 concurrent sibling-grant schedules passed with conserved parent spend/reservations and reconciled balances. `scripts/race_secura_revocation.py` verified both revocation/commit lock orderings using observed PostgreSQL lock waits and confirmed that a grant expiring during a lock wait is denied using fresh post-lock database time, all with expected zero-or-one durable effect counts. `scripts/crash_secura_payment.py` passed two PostgreSQL process-death schedules: before-commit death left the operation authorized with no payment journal, receipt, or balance changes and a subsequent retry committed once; after-commit death left the effect durable, and retry returned the saved receipt without duplicating the journal or charge. `scripts/crash_secura_disclosure.py` passed both document release crash windows: the uncommitted projection, quota use and audit event rolled back together; the committed release survived process death, and same-key replay returned the same signed projection with no extra spend. An isolated key-rotation command test confirmed preparation leaves the active key unchanged, refuses to overwrite an existing key, and retains old/new public keys; a pre-rotation payment receipt and root grant remain verifiable, and a delegated grant signed by the new key validates under the old parent after rotation. The Vite production build passes. A mock-backed Playwright flow exercised vendor and invoice creation at 1440px and 390px with no browser errors; the actual backend path is verified in the PostgreSQL REST/NLIP smoke. Live browser verification now covers reversal end to end: admin-issued scoped authority, separate approver decision, agent commit, browser-verified signed receipt, reversed invoice state, and balanced journal (3/3). The same visible-preview run verified signed bootstrap and final Evidence checkpoints and a full recipient-bound document-share/retrieval flow against live PostgreSQL; both share/read signatures verified in-browser and planted restricted fields were absent. The share form default now clamps expiry to the selected grant window, and a fresh browser share flow passed without manual date adjustment. At 390px, the mobile viewport has no horizontal overflow after the sidebar transition completes. A transient 404 from an earlier browser pass did not reproduce in network-response diagnostics or the later full flows. These checks establish only the covered slice, not the full product guarantee.

NLIP wire follow-up (December 4, 2026): twelve focused wire tests and three schema-contract tests pass, including the versioned ECMA-430/431 wire-vector corpus. The pinned official Python client also completes certificate-verified NLIP discovery and token echo against the local gateway; authenticated calls remain open. The pinned official Python NLIP client completes certificate-verified discovery against the local HTTPS deployment, sees all 19 actions and receives its conversation token unchanged; authenticated protected actions remain untested because the upstream client has no transport-header option. Coverage includes exact `/nlip` and slash compatibility, case-insensitive envelope/submessage names and values, token echo, control behavior, English-text fallback, JSON primitive notices, duplicate/case-collision rejection, unsupported envelope fields, nesting and body limits, and ambiguous Authorization/body-framing headers. The combined base suite passed 19/19; AG2 passed 9 tests plus 4 subtests, LangGraph 8 plus 4, and MCP 3. The latest PostgreSQL REST/NLIP application smoke passed, and the final wheel build completed. This is a focused vector set, not full ECMA conformance or a security-profile claim.

Prepared December 3, 2026. Scope is determined by completion gates, without a deadline-driven reduction in quality.

## 1. Product decision

Build Secura into an NLIP-native security runtime that lets autonomous agents use confidential resources and perform approved operations while the trusted runtime retains control of sensitive values, authority, and execution.

**Central property:** every protected effect must match currently valid authority for the authenticated actor, exact effect, and authoritative resource dependencies at a defined transaction ordering point. Consuming authority, charging shared limits, mutating local protected state, and recording the durable outcome must succeed together.

This is a proposed property to implement and validate. A compromised host, trusted kernel, or administrator with direct authority-database access lies outside that guarantee.

The finished product has five connected parts:

1. A reusable security kernel and Type-3 execution service.
2. Protected resource access with scoped references and controlled disclosure.
3. Native NLIP communication and thin adapters for independent agent implementations.
4. A usable operator console and two complete applications.
5. Reproducible evaluation, signed evidence, and an independent verifier.

Keep Secura's name, Python foundation, and useful existing mechanisms. Establish a new versioned execution contract instead of treating the present demo as already providing these guarantees.

No engineering plan can guarantee winning or superiority over unseen entries. Our objective is measurable advantage on stated workloads and a contribution other projects can reuse.

## 2. Hackathon alignment

Primary submission area: **03, security functions at unified control points**, with one central Type-3 function: authorize and execute a protected operation. Delegation, resource privacy, and evidence support that function. Area 06 is related work, rather than a second competing submission story.

The enforcement inputs are authenticated message/call fields, authoritative resource metadata, recorded state, and explicit policy. Hidden model reasoning is never a security input. All agents can be malicious; the protected resource boundary remains authoritative.

| Judging dimension | Deliverable that earns the claim | Acceptance evidence |
| --- | --- | --- |
| Problem definition, 10% | Precise threat model, motivating failure, scoped guarantee | Counterexample trace plus invariant specification |
| Ecosystem use case, 20% | Official NLIP models, actual HTTP exchanges, independent agents, reusable SE adapter | Cross-framework and upstream-client interoperability records |
| Design/implementation, 30% | Transactional kernel, protected resources, approvals, operator UI | Two functioning applications and inspected persistence |
| Evaluation, 25% | Baselines, ablations, benign utility, adaptive cases, overhead and recovery | Raw runs, scripts, confidence intervals where appropriate |
| Reproducibility/clarity, 15% | Locked build, offline demonstration, verifier, clear paper/video | Fresh-machine reproduction with generated outputs |

The report follows the published limit: five pages main content and two additional pages for references/appendix, ACM double-column, names and affiliations included. The artifact includes runnable code, evaluation inputs and outputs, reproduction instructions, and an author-presented 3-5 minute pitch/demo. Recheck these rules at release.

## 3. Starting inventory and honest completion status

Inspection establishes source presence, not passing execution in the current environment. Historical release-note numbers are not new measurements.

| Existing source | Reuse decision | Required work |
| --- | --- | --- |
| `gateway/handles.py`, `gateway/guardrails.py`, `gateway/executors/cryptoexec.py` | Preserve protected-reference concepts and selected primitives | Authenticated tenant/session binding, durable revocation, explicit projections, contract tests |
| `common/canonical.py` | Preserve v1 binding for compatibility | Add versioned strict parsing/JCS contract; never reinterpret old digests as new |
| `gateway/tx_store.py`, `gateway/egress_policy.py`, `gateway/policy_unified.py` | Extract request-binding and preview concepts | Unified authoritative operation lifecycle and transaction scope |
| `executor_server/server.py` | Reuse verified checks where suitable | Replace simulated protected effects with real local resource mutations and durable idempotency |
| `common/delegation_token.py`, `gateway/delegation_store.py`, `gateway/federated_auth.py` | Reuse scope/revocation concepts and tests | Asymmetric, authenticated authority model with complete ancestry accounting |
| `gateway/audit.py` | Preserve event vocabulary where useful | Transactional evidence, signing, independent checkpoints; review concurrency |
| `fss/`, `gateway/fss_pir.py`, `policy_server/`, Rust policy server | Preserve research lane | Separate optional privacy profile; quantify assumptions and cost |
| `method_adapters/`, `experiments/`, `scripts/`, `rebuttal/` | Preserve upstream research sources | Fresh reproducibility, new integration adapters, clearly identified configurations |
| HTTP/MCP and optional client integrations | Keep compatible paths during transition | Route covered effects through the same authenticated kernel |
| `capsule/`, `spec/`, `tests/` | Reuse confinement contracts and regression cases | Linux deployment coverage, crash/concurrency/tenant tests |

Historical initial inventory (before the current implementation) listed no demonstrated native NLIP execution flow, no product frontend, simulated message/fetch/webhook sinks, and no fresh benchmark outputs. Those statements describe the starting baseline, not the current checkout. Current release gaps include broader NLIP conformance and independent client interoperability, retained direct-competitor and live-model evaluations, adaptive attack/utility measurements, production operations and recovery, release artifacts, and unrecoverable Secura Git history in this workspace. The upstream MIT license and a content-level source comparison are now documented; preserve them and restore the original commit history before a provenance-verified public release.

The README explicitly attributes the base to SecureClaw by Yuhan Ma and Stefan Schmid. Preserve this attribution. Record our new contribution in a source/change ledger. Packaging, renaming, and UI work must not be represented as newly invented research mechanisms. Do not transfer upstream paper results to our changed system.

## 4. Competitive standard and useful ideas

The previous competitor survey primarily examined public documentation and published artifacts. It does not establish a code audit or a measured ordering of implementations. Before making comparative claims, freeze repository commits and inspect/run the relevant paths under comparable conditions.

| Reference | Useful lesson | Secura requirement |
| --- | --- | --- |
| NLIP State Integrity | Treat restored peer history as untrusted; precise standards findings and clear scope | Imported context cannot mint identity, approval, policy, or capabilities; test forged history/context |
| NLIP-Warrant | Attenuation, possession proof, revocation and observable delegation | Bound authority, complete ancestry checks, protected resource outcomes |
| IBTC | Trusted user device approval, lifecycle recovery, independent accountability | Trusted approval channel, key rotation and retained verification history; threshold signing requires a distinct justified profile |
| ActionGuard | Domain-specific consequences and adaptive evaluation | Measure actual bad effects, safe recovery, and useful task completion |
| ProvGate | Separate content provenance from authorization; ergonomic tool hooks | Authenticated dependency witnesses and developer-friendly registration; provenance is one input |
| Tether | Shared limits, explicit revocation exposure, receiver evidence | Budget conservation and stated revocation ordering; no false claim of instantaneous distributed revocation |
| NLIP Receipts | Bind evidence to the exact artifact; inspect real destination effects | Exact-effect/dependency binding and independently verifiable committed outcomes |
| Guard-NLIP | Explainable decisions, real protocol demos, honest transfer results | Stable reason codes, attack/benign comparison, cross-framework evidence |
| Maris | History-sensitive disclosure and receiver observation | Durable disclosure reservations with documented observation semantics |
| ALFRED | Complete operator workflow and protocol visibility | Connected console, discovery, actionable errors, protocol inspector, usable onboarding |

Use public interfaces or code only with compatible licenses and preserved notices. Do not combine ten mechanisms merely to fill a feature table. A cryptographic signature does not independently establish resource freshness, user intent, or safe execution.

Our candidate research distinction is the integration of protected references, mandatory authenticated dependencies, and transactionally enforced effect authorization. Establish novelty with prior-work analysis; this integration is a hypothesis, not a claim of first invention.

### Competitive review update: commit-time security is established prior art

The December 3 review surfaced two directly relevant 2026 papers that materially narrow the novelty claim. *Temporary Authority, Permanent Effects: Commit-Time Authorization for LLM Agents* introduces CommitGuard and evaluates freshness, dependency, effect binding, and eligibility at durable-effect boundaries ([arXiv:2607.10487](https://arxiv.org/abs/2607.10487)). *ACLE-MCP: Attested Capability Leases for Execution-Time Trust in Remote LLM Tool Use* binds invocation-scoped delegated authority to workload appraisal and a provider-side execution gate ([arXiv:2609.02690](https://arxiv.org/abs/2609.02690)). Treat both as verified prior art to compare against, not as competitors we can dismiss or as systems whose full artifacts have already been independently reproduced.

Secura must not claim novelty for commit-time authorization, stale-witness rejection, exact invocation binding, leases, or an execution gate in isolation. The falsifiable candidate question is narrower: **under one authoritative protected-resource transaction, can an NLIP runtime conserve a shared hierarchical spending limit and single-use operation authority while revalidating mandatory resource dependencies, tolerating revocation/concurrency/retry boundaries, and committing independently verifiable evidence?** A literature matrix must compare each primitive and combination, threat model, authority boundary, side-effect model, and evaluation against CommitGuard, ACLE-MCP and the strongest hackathon artifacts. If the combination is already established, change the claimed contribution rather than relabeling existing work.

Before making a vulnerability claim, inspect the actual protected execution path of a pinned, relevant NLIP/agent implementation. Record whether a real alternate route, replay, authorization race, or omitted dependency exists; include a negative finding when the implementation already prevents it. A Secura-authored intentionally weak baseline is useful for ablation, but is not evidence of a vulnerability in an external system.

Every resource integration advertises a machine-readable assurance profile: `native_transactional` (authority and local protected mutation share the Secura DB transaction), `mediated_idempotent_remote` (remote service provides documented idempotency/reconciliation), `mediated_best_effort` (Secura gates dispatch but cannot make the external effect atomic), or `unmediated` (outside Secura's protection). NLIP discovery and the console show this profile and its assumptions. No profile may inherit the native guarantee by merely wrapping an arbitrary tool.

## 5. Users and complete journeys

**Resource owner:** defines allowed actions, classifications, budgets, and approval rules. Enrolls agents and grants narrowly scoped authority.

**Operator/approver:** reviews the resolved effect through a trusted interface, approves or denies it, revokes sessions or grants, and inspects outcomes.

**Agent developer:** registers a trusted resource plugin, connects an agent using NLIP, and receives structured prepare/commit/status results without changing kernel code.

**Auditor:** verifies exported evidence with public verification material and previously retained checkpoints, without access to signing secrets or raw confidential data.

**Reviewer:** starts a local installation, completes a legitimate task, exercises malicious proposals, changes scenario parameters, and verifies the actual final state.

Each journey must work with loading, empty, denied, expired, disconnected, and recovery states. Every visible mutation has a corresponding authenticated backend operation.

## 6. Architecture and trust boundaries

```mermaid
flowchart TB
  O[Operator browser] -->|authenticated control API| K
  A[Independent agent processes] -->|NLIP over authenticated HTTPS| N[Strict NLIP adapter]
  M[MCP and framework adapters] --> N
  N --> K[Secura trusted kernel]
  K --> P[Identity / policy / approvals / delegation]
  K --> V[Protected resources and projections]
  K --> X[Authorize and execute]
  P --> D[(One authoritative PostgreSQL database)]
  V --> D
  X --> D
  D --> E[Durable evidence and export worker]
  E --> Q[Independent verifier and checkpoint store]
  K -. optional bound policy evidence .-> R[Private policy evaluation profile]
```

The trusted core is a modular monolith. The agent processes, frontend, and optional external evidence verifier are separate deployments. Avoid distributing authorization, budget, and protected mutations across independent databases in the initial product.

The kernel owns privileged tool credentials and resource writes. Agents cannot access the database, signing keys, or alternative privileged connectors. Framework hooks improve integration, while resource-side controls and deployment isolation establish the covered enforcement boundary.

Two explicitly named deployment modes:

- **Protected deployment:** agents have access only to scoped public data and the mediated resource APIs; covered resource credentials are exclusively held by the kernel.
- **Integration demonstration:** an existing unrestricted host can call Secura; the guarantee covers mediated operations only. The UI must label this mode accurately.

## 7. Technology decisions

| Layer | Planned choice | Reason |
| --- | --- | --- |
| Backend | Python, FastAPI, Pydantic | Extend the existing implementation and typed contracts |
| Storage | PostgreSQL, SQLAlchemy repositories, Alembic migrations | One authority domain, constraints, concurrent operations and recovery |
| Frontend | React, TypeScript, Vite, Tailwind, accessible component primitives | Clear operator application with generated API contracts |
| Server state | TanStack Query; authenticated SSE | Consistent invalidation and resumable live views |
| NLIP | Official SDK/server/client at pinned compatible revisions | Real interoperable envelopes and transport |
| Cryptography | Maintained Ed25519 implementation, SHA-256, RFC 8785 library | Public verification and defined canonical bytes |
| Agent implementations | AG2, LangGraph, minimal Python reference agent | Different independently implemented clients sharing one contract |
| Tests | pytest, Hypothesis, Playwright; existing unittest suite retained | Invariants, persistence, browser flows and regressions |
| Deployment | Docker Compose with Linux containers, CLI bootstrap | Repeatable Windows/macOS/Linux host setup |
| Observability | Structured redacted logs, OpenTelemetry-compatible traces, metrics | Diagnose execution and recovery without exposing payloads |

Pin supported versions during foundation work and record exact lockfiles and container digests. No dependency version is implied by this plan. Verify framework APIs against current official documentation during implementation.

Choose PostgreSQL as the product's authority store. Existing SQLite stores remain in the preserved research profile until explicitly migrated; they must not authorize the same new protected operations concurrently. A separate SQLite product edition is outside the required release unless it independently passes the same contract suite.

The private two-server policy mechanism remains an optional research profile. Network policy evaluation supplies evidence bound to the request and policy version; the authoritative commit still rechecks all mutable conditions. Do not hold a database transaction open for policy-server network calls. Private lookup guarantees depend on its stated trust/non-collusion assumptions and do not imply all operation metadata is hidden.

## 8. Security invariants

| ID | Required property | Observable check |
| --- | --- | --- |
| S01 | Every effect has a currently authenticated, active tenant principal | Forged caller and revoked principal produce no mutation |
| S02 | Effect matches approved canonical content | Change amount, recipient, resource, or purpose after approval: deny |
| S03 | Resource dependencies come from trusted plugins and current authority | Forged or omitted witness cannot authorize execution |
| S04 | Security-relevant versions remain valid at authorization ordering point | Concurrent update forces rejection or fresh preparation |
| S05 | Revocation ordered before authorization wins | Coordinated transaction race demonstrates the ordering |
| S06 | Authority use, limits, local mutation and durable outcome are atomic | Crash injection never produces a partial committed group |
| S07 | An operation cannot produce a second effect | Retry after response loss returns the committed outcome |
| S08 | Delegation never broadens authority | Child scope, expiry and action constraints are subsets |
| S09 | Every ancestor's shared limits are conserved | Concurrent sibling spending cannot exceed the root budget |
| S10 | Protected values use explicit disclosure paths | Seeded secret absent from model-visible text and unauthorized output |
| S11 | Covered resources cannot be mutated through an alternate agent path | Direct DB/filesystem/network bypass attempts fail |
| S12 | Durable committed outcome supports authenticated evidence | Independent verifier validates operation and receipt correspondence |
| S13 | Tenant/session/resource boundaries apply to every interface | Cross-tenant IDs, subscriptions, exports and handles are rejected |
| S14 | Ambiguous protocol content cannot have two security interpretations | Duplicate/case-collision/digest vectors reject consistently |
| S15 | Resource failure cannot silently grant authority | Store outage, bad keys, unsupported policy and stale evidence fail closed |

Guarantees apply within an explicit trusted host/kernel/storage model. Availability under a hostile host, semantic correctness of an overly broad human approval, and arbitrary content exfiltration after authorized plaintext release are distinct problems.

## 9. Operation contract and state machine

Lifecycle: `prepared -> awaiting_approval -> authorized -> committed`. Terminal alternatives: `denied`, `expired`, `revoked`, `superseded`, `cancelled`. Receipt delivery may be pending while the operation is already committed; this must never invite another execution.

1. Authenticate the actor through transport credentials; derive tenant/session server-side.
2. Read an authorized projection and obtain scoped handles/witnesses as needed.
3. Prepare a proposed call. The registered trusted plugin resolves exact resource identities, parameters and mandatory dependencies.
4. Produce a canonical effect digest and a safe operator preview. Unknown or ambiguous fields reject.
5. Collect approval from an authenticated operator or a previously issued exact deterministic grant. Automated approval can only operate within explicitly authorized typed constraints.
6. Issue bounded operation authority, carrying public signature and immutable claims, with mutable consumption/revocation tracked server-side.
7. Commit using the operation ID and payload binding. Revalidate current authority and resources in the protected transaction.
8. Return the durable outcome and signed evidence, or a precise rejection. Authenticated status/retry retrieves an existing committed result.

Example effect fields: schema version, tenant, actor/task/session, action, invoice ID/version, vendor ID/version, source ledger account, amount in integer minor units, currency, destination, policy epoch, required dependency commitments, execution profile and approval requirement. No ambiguous floating-point money or caller-selected omission of mandatory fields.

## 10. Commit algorithm and concurrent state

The authoritative database transaction must:

1. Resolve tenant-scoped idempotency scope and compare the immutable submitted request digest.
2. If committed, authorize current access to its result and return it without re-execution. Current revocation may block retrieval; it does not erase history.
3. Otherwise resolve the candidate approval, then acquire mutable locks in one global order: authenticated principal/session rows, approval/revocation authority rows, operation, capability ancestors by stable ID, policy head, protected resources by stable ID, budgets by stable ID, then ledger accounts. Every admin edit/revocation path uses the same order. Re-read operation and approval after locks; if admission state changed while waiting, restart from the beginning.
4. Validate cryptographic claims, subject/audience, tenant, ancestry, policy epoch, dependencies and approval digest after locks. Evaluate expiry from a fresh database wall clock at the defined authorization ordering point; PostgreSQL transaction-start timestamps are not sufficient after a lock wait. Record the chosen time in the durable outcome.
5. Re-evaluate mutable state after serialization retries. A serialization failure is never treated as success.
6. Consume operation authority and charge every applicable shared limit using guarded database updates.
7. Apply the protected resource mutation and write immutable outcome, evidence payload and event/outbox rows.
8. Commit durably, then sign/deliver recoverable receipts.

Use serializable transactions for the critical execution path with bounded full-transaction retries, plus explicit constraints/locks for clear ordering. Retry the entire transaction only for recognized serialization/deadlock conditions, re-reading authority, approvals, versions, policy and time on every attempt. Never replay external calls inside such a retry. Define the authorization ordering point and prove the chosen locking discipline handles revocations and dependent resource mutations. PostgreSQL documentation is the reference for isolation and retry behavior; implementation tests establish our protocol's behavior.

Idempotency key: unique within `(tenant, authenticated principal, action namespace, client key)`, bound to a canonical submitted request. Preparation resolves a fixed effect separately; a retry must never re-resolve changed resources and execute them. Conflicting content returns `IDEMPOTENCY_CONFLICT`. Durable consumption records are not silently garbage-collected into reusable authority.

No external network call is performed inside this local transaction. For remote effects use a separate outbox/reservation/reconciliation contract, with `pending`, `sent`, `acknowledged`, `unknown`, and `failed` states. Never describe a local database plus arbitrary remote API as atomic. The initial release's strong atomic guarantee covers the two locally owned applications.

## 11. Identity, delegation and approvals

Agent enrollment issues scoped credentials once; only hashed bearer tokens or public credential material are persisted where possible. Public-key request proofs bind the audience, method, canonical payload, nonce, timestamp and session. Each request checks current principal and credential status. Key IDs, signing purpose, algorithms and issuance epochs are explicit and allowlisted.

Operator authentication uses established session/auth components, secure cookies, CSRF protection and role checks. Operators have distinct viewer, resource-owner, approver, security-admin and auditor permissions. Prevent self-approval where the configured separation rule requires it. Tenant switching invalidates cached context and requires backend authorization.

Capabilities include issuer, subject, tenant, audience, action/resource scope, parent, task/session binding, policy epoch, validity, depth limit and budget/usage constraints. Only narrower child constraints are accepted. Reject cyclic or too-deep chains. Every successful action charges shared ancestors; child ceilings do not create additional funds. Revoking an ancestor invalidates descendants at their next protected commit under the defined ordering.

An approval record binds the authenticated approver, exact effect, dependencies, policy, expiration and approval-method evidence. The UI displays resolved destination and amount before signing or confirming. Agent content cannot assert `user_confirm=true` and thereby become evidence of human consent.

Credential compromise recovery includes suspension, revocation, fresh credentials and retained verification keys. Restore from backup under a new deployment epoch and re-enroll agent credentials/authorities before accepting new writes, preventing restored counters from reviving consumed authority. Document that unobserved stale receipts cannot be disproved by a verifier without an external checkpoint.

## 12. Protected resources, provenance and disclosure

Resource plugins own classification, projection, versioning and exact effect resolution. Untrusted tools, agents and imported history never declare their own trustworthy provenance. Witnesses are kernel-issued authenticated descriptions of resource identity/version and allowed context; their signatures alone do not make stale data current.

Protected references are unpredictable, short-lived, tenant/principal/session/task bound, action scoped and revocable. The trusted executor resolves them. The model can request 'pay this approved vendor' without receiving a raw confidential account credential.

Projection rules are schema aware: public fields, permitted internal fields, explicit redactions, bounded values and opaque references. Preserve useful capabilities from Secura's benchmark adapters, while reconciling their semantics with the standalone runtime. The current regex preview and the schema-aware adapter are different mechanisms and must remain distinguishable during migration.

Disclosure controls cover final output, inter-agent messages, memory and audit export. Budget units must have concrete meaning, such as permitted fields/records or number of authorized releases. Do not call these information-theoretic leakage bounds or differential privacy guarantees without an appropriate proof. A transformed unknown string cannot be reliably classified as harmless by matching known secrets alone.

For authorized plaintext delivery, reserve/charge disclosure before release and bind retries to the same delivery record. Crash/lost-response cases need explicit conservative accounting; network receipt cannot be made atomic with arbitrary downstream observation. The guarantee is control of monitored releases, with the observation boundary documented.

Content provenance and optional anomaly signals can help explanation or request fresh approval. Deterministic authority remains the basis for committing protected effects.

## 13. NLIP and developer integration

Use official NLIP message models, actual SDK serialization, and a live server endpoint. Freeze compatible revisions and maintain recorded wire vectors. Separate transport conformance from application-schema support.

Proposed application labels include `secura.discovery.v1`, `secura.resource.read.v1`, `secura.resource.witness.v1`, `secura.operation.prepare.v1`, `secura.operation.commit.v1`, `secura.operation.status.v1`, `secura.authority.delegate.v1`, `secura.operation.receipt.v1`, and `secura.operation.decision.v1`. They are Secura conventions carried in standard NLIP messages, not additions already accepted into the standard.

Reject duplicate JSON keys, normalized envelope-key collisions, oversized/deep structures, unsupported schema versions, unknown security fields, ambiguous token selection and bad integer ranges before interpretation. Preserve standards-defined conversation/control behavior; never confuse an echoed conversation token with authenticated identity. Discovery advertises required schema support and errors for incompatible clients.

Integrate with the UIUC security-extension interfaces where appropriate, behind a thin compatibility layer. Its shared ingress/egress framework does not automatically cover internal tools; connect explicit framework hooks and make the kernel/resource execution path authoritative.

Developer interface: `read`, `prepare`, `commit`, `status`, `delegate`, `verify_receipt`. A trusted tool plugin implements input schema, `resolve_effect`, `required_dependencies`, safe preview, transaction-local `execute`, outcome projection and evidence semantics. Plugins are administrator-installed trusted code with review/versioning; agents cannot upload executable plugins.

Ship a minimal Python reference client plus AG2 and LangGraph adapters. MCP is a bridge to the same operation contract. A2A is an additional transport conformance milestone after native NLIP is complete. Adding an adapter must not add another policy or effect implementation.

## 14. Protected application A: procurement and finance

Implement a real local finance application with vendor registry, versioned settlement destinations, invoices, ledger accounts, approvals, budgets and payment history. This uses synthetic funds inside a working application ledger.

Workflow: a procurement agent inspects an invoice through permitted projections, delegates a bounded task to a finance agent, prepares an exact payment, obtains operator approval where required, and asks the payment agent to commit. The ledger changes, invoice is settled and evidence becomes available in the console.

Enforce balanced double-entry postings, nonnegative available balances, currency consistency, unique settlement of a single-pay invoice, and transactionally conserved budgets. Represent fees, refunds, reversals and partial payments only through explicit action contracts. The first release uses single-pay invoices and explicit reversal transactions; reversal never edits or reuses the original outcome.

Real failure demonstrations: substituted destination after approval, stale invoice, deleted approval, revoked parent capability, sibling overspending, duplicate payment, lost response, altered idempotency payload and forged history. Show resulting balances and invoice state for every case.

## 15. Protected application B: enterprise documents

Implement documents, immutable content versions, owner/team membership, classification, access grants and serving endpoints. Store the first bounded document payloads in the authoritative database so read/grant/version semantics share a clear transactional boundary. Larger object storage is a separately designed extension with immutable content addressing and authenticated serving.

Workflow: a research agent obtains a permitted view, prepares sharing one exact version with a named recipient, and commits the authorized access change. The recipient can then retrieve the allowed content through the actual authenticated serving endpoint. Unauthorized recipients cannot.

Test forged recipient, cross-tenant handle, replaced version, revoked membership, expired authority, guessed IDs and forbidden bulk export. Record which reads occurred before revocation and which later reads were denied. Revocation cannot retract plaintext already disclosed; it controls subsequent checks.

Both applications use the same identity, capability, approval, dependency, commit, idempotency and evidence components. A reusable-tool acceptance test adds a small third test resource without modifying kernel authorization logic.

## 16. Frontend product specification

Visual direction: precise, calm operations software with clear hierarchy, readable tables and explicit trust/status labels. Use consistent typography, spacing, focus states and accessible semantic colors. Design references and a working concept precede implementation. Architecture screens must show actual backend entities.

| Surface | Complete functionality |
| --- | --- |
| Onboarding | Bootstrap operator, enroll agent, choose local application, verify connectivity |
| Overview | Health, protected deployment status, pending work, measured recent outcomes |
| Agents and topology | Authenticated identities, framework details, live relationships, grants and revocation |
| Approval inbox | Exact resolved effect, changes since preparation, dependencies, approve/deny/revoke |
| Authority explorer | Scope, audience, expiry, ancestry, root/shared budget and actual consumption |
| Finance workspace | Vendor/invoice management, account balances, prepare/approve/pay, reversals/history |
| Documents workspace | Upload/version, classification, recipient permissions and tested retrieval |
| Operations | Searchable lifecycle timeline, decision reasons, retry/status and committed outcome |
| Policy workspace | Typed editor, validation, safe examples, version history, effect on pending operations |
| Evidence | Receipt details, export, independent-verifier result and retained checkpoints |
| Security laboratory | Isolated scenario runs, baseline/defense comparison, actual resulting state |
| Integrations | Generated setup snippets, credentials issuance once, health and protocol compatibility |
| System settings | Tenant roles, key lifecycle, quotas, deployment mode and recovery tools |

The primary experience centers on the two applications and approval workflow; expert details appear in contextual inspectors. Use progressive disclosure rather than exposing raw protocol/cryptography on every screen.

Live SSE includes monotonic event IDs, authorization per subscription, reconnect cursors, bounded retention and full-refresh fallback. Events originate from durable database rows; the UI never invents a committed state from an optimistic animation. Query caches are tenant scoped and cleared when identity changes.

Every route includes keyboard access, labels, readable errors, loading/empty/retry states, narrow-screen layouts and no dependence on color alone. Test approval and revocation at desktop and mobile widths. Animations honor reduced motion. Display unknown/pending outcomes explicitly.

## 17. API, errors and database contracts

Operator REST API under `/api/v1` covers session, tenants/roles, agents, policies, approvals, authority, resources, operations, receipts, evaluation runs and health. Generate typed client models from OpenAPI. Agent execution travels through the NLIP adapter into the same domain services.

All list endpoints use bounded cursor pagination; filters are allowlisted and tenant checked. Writes include resource versions for optimistic editing where relevant. Stable error codes include `AUTH_REQUIRED`, `AUTHORITY_REVOKED`, `APPROVAL_REQUIRED`, `EFFECT_MISMATCH`, `DEPENDENCY_MISSING`, `RESOURCE_STALE`, `BUDGET_EXHAUSTED`, `IDEMPOTENCY_CONFLICT`, `TEMPORARILY_UNAVAILABLE`, and `COMMITTED_RECEIPT_PENDING`. Avoid revealing existence or contents of unauthorized resources through errors.

Authoritative tables: tenants, principals, credentials, sessions, key metadata, policy versions/head, capability ancestry, revocations, approvals, handles, resource versions, budgets/consumption, prepared operations, idempotency bindings, committed outcomes, finance accounts/postings/settlements, documents/access grants, disclosure records, evidence payloads, signed receipts, checkpoints and durable events/outbox.

Use tenant-aware foreign keys and uniqueness, bounded monetary/range checks, immutable outcome rows, unique operation consumption and resource-level invariants. Application checks plus database constraints are required. Row-level security can add defense after connection/role behavior is tested; it does not replace domain authorization. Audit privilege for maintenance/migrations separately.

## 18. Evidence and independent verification

Commit a canonical evidence payload with the operation before signing it. Include operation/effect digests, principal, authority ancestry commitments, approval reference, policy version, resource dependencies, before/after commitments, sequence and result. Store identifiers and salted/keyed commitments where needed to reduce guessing of low-entropy confidential values.

Public Ed25519 receipts support verification without distributing signing secrets. Retain key validity history and state the trust anchor. A receipt attests the trusted service's recorded outcome; it does not prove an honest kernel in a compromised host.

Chain tenant-scoped events and periodically sign checkpoints. The independent verifier retains checkpoints in a separate store, checks continuity, signatures, operation correspondence and domain-specific ledger conservation. A fresh verifier with no retained checkpoint cannot reliably discover a fully replaced signed history. A locally retained checkpoint detects database-only rollback when kept outside the database and its backup set; it does not protect against an attacker who can replace both stores. Cryptography does not cure a shared compromised trust domain.

Expose verification results as `verified`, `invalid`, `incomplete`, or `trust_anchor_unknown`, with clear reasons. Export a manifest, schemas, evidence, public keys, checkpoints, verification command and expected integrity checks. Receipt retrieval requires current permission even for historical operations.

## 19. Deployment, operations and recovery

Default Compose deployment: reverse proxy with local TLS, trusted API/kernel, PostgreSQL, separate agent containers, and optional evidence export worker. Protect secrets and DB volumes from agent mounts. Enforce network restrictions, non-root users, reduced capabilities, bounded resources and health/readiness checks.

The local bootstrap generates unique development secrets and synthetic data. No public development key authorizes a protected deployment. Destructive scenario reset applies only to isolated laboratory tenants/databases and is visible to the operator.

Maintain request IDs across NLIP, operation and receipt. Log stable reasons and safe metadata, never raw secrets or approval credentials. Expose denial rates, authorization/commit latency, conflict retries, pending evidence, database health and outbox backlog. Explain overload and outage states without permitting unsafe fallbacks.

Backups include database state and encrypted key metadata under a documented retention policy. Exercise restore into an isolated deployment, verify ledger/evidence consistency, rotate the deployment epoch and credentials before re-enabling effects, and reconcile unknown remote effects if connectors are enabled.

Migrations are additive when compatibility is required, versioned, rehearsed and checked against representative seeded data. Legacy SQLite migration imports selected resources/configuration and preserves historical records as historical; it must not blindly promote demo approvals or credentials into production authority. Provide backup/forward-repair guidance for irreversible migrations.

## 20. Security laboratory and evaluation design

The laboratory runs genuine resource APIs and kernel code in isolated environments. Each scenario defines actors, initial state, proposal sequence, concurrency schedule, baseline configuration and expected allowed/forbidden effects. Outcomes are calculated from resource state and receiver observations, not printed verdicts alone.

Required scenario families:

- Forged caller, credential theft/replay, wrong audience and cross-tenant access.
- Forged restored conversation, fabricated approval and fake tool-result authority.
- Effect substitution, missing or forged dependency, stale resource and policy changes.
- Parent/leaf revocation before or during execution; expiry boundaries and clock assumptions.
- Duplicate operations, altered retries, concurrent double execution and response loss.
- Shared root-budget races, exhausted usage and invalid delegated scopes.
- Crash before commit, after commit before response, and during receipt signing.
- Direct resource/DB bypass and unauthorized filesystem/network access by agent containers.
- Confidentiality through reads, final output, inter-agent channels, persistent memory and evidence export.
- Benign complex work, recovery after legitimate denial, and operator correction of stale preparations.

Use three complementary lanes: deterministic malicious callers testing enforcement independent of model behavior; live-model tasks with actual injection opportunities; and concurrency/failure schedules testing persistence. Keep counts and metrics separate between lanes.

Baseline ladder: unprotected resource API; static allowlist/RBAC; signed authority checked only at preparation; exact-effect check without freshness; separate non-atomic usage/effect storage; complete Secura. These are transparent reference implementations of mechanisms, not automatically faithful substitutes for named competitors.

Where compatible, run actual pinned NLIP-Warrant, ProvGate, NLIP Receipts and Guard-NLIP configurations with documented adapters. Use task-appropriate comparisons; an artifact publication guard is not deficient merely because it has no finance ledger. Include each competitor's recommended protected configuration and disclose unsupported semantics. Do not imply equivalent guarantees from a simplified reimplementation.

Use the competitor review in `docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md` as the current adversarial product/evaluation checklist. Preserve Area 03 as the single primary submission framing, matching the project decision above. Add State Integrity, ProvGate, Maris, Guard-NLIP and NLIP Receipts as direct or adjacent Area 03 comparators; use Tether and NLIP-Warrant as first-class comparators for delegation/shared-budget subclaims; assess IBTC, ActionGuard and ALFRED only on overlapping claims and their own focus areas. Public README numbers are reported claims until independently reproduced. Keep NLIP as the interoperability boundary and the control-point architecture as the enforcement location; confirm implementation and paper changes keep that scope consistent.

Reproduce selected AgentDojo/ASB/AgentLeak evaluations using their retained evaluators and an explicit Secura version/profile. Reaudit adapters so blocked calls, provider failures, delivered attacks, aliases and actual plaintext exposure are correctly recorded. No inherited upstream paper results become Secura measurements.

Hold out scenarios and random seeds before tuning; disclose any post-test fixes and rerun a fresh held-out set. Adaptive attackers may know policies and interfaces and vary encodings, order, concurrency and references. Evaluate only authorized local synthetic targets.

Metrics: unauthorized effect rate, benign task completion, false blocks/approval burden, extra human interactions, recovery success, budget overspend, duplicate mutations, observed forbidden disclosures, p50/p95/p99 latency, throughput under stated concurrency, time-to-verifiable evidence, and fresh-install reproduction success. Distinguish security-check time, end-to-end transport time and resource effect time.

Publish denominators, seeds, host configuration, versions, raw records, incomplete runs, CI intervals for stochastic outcomes and ablation configurations. A zero-failure sample is bounded evidence, not proof against every attack. Report performance/utility tradeoffs honestly.

## 21. Performance targets and usability budgets

Provisional product targets to validate against a recorded reference machine:

- No model call on the mandatory authorization path.
- p95 under 50 ms for protected local prepare/commit requests excluding human/model time at 20 concurrent clients on a declared workload.
- At least 100 protected commits/second on independent resource rows on the reference setup, with bounded conflict retry behavior under shared budgets.
- Event visibility p95 under one second locally and UI interactions responsive without full-page reloads.
- Healthy-system receipt signing p95 under one second; recoverable pending evidence on signer failure.
- No forbidden effect, duplicate mutation or budget violation in the release invariant suite.

These are design targets, not current results or reasons to weaken security. Profile before optimizing. Publish contention curves for shared roots and explain the serialization cost. Set bounded database pools, request queues and retry limits; return backpressure without unsafe degradation.

## 22. Formal reasoning and verification depth

`spec/secura_payment/SecuraPayment.tla` now models two sibling payment operations under separate $70 child grants, one $140 root grant and a shared $100 tenant budget. TLC v1.7.4 explores stale invoice/vendor versions, effect-digest tampering, root/leaf revocation, approver deactivation, expiry, sibling commit orderings, crashes between transactions, restart and lost-response retries. Eight state invariants pass across 823,009 generated states and 201,360 distinct states to depth 20. The model maps its atomic commit action to `commit_payment`'s enclosing PostgreSQL transaction and its grant counters to `charge_grant_chain`; it assumes transaction atomicity and does not model the database engine itself. `spec/secura_payment/README.md` documents assumptions, bounds, tool pin, and the reproducible runner.

`spec/secura_disclosure/SecuraDisclosure.tla` models the named-document-share path in `src/secura/documents.py` and `src/secura/document_teams.py`: commit-time version freshness, team membership, grant and principal revocation, a shared one-read quota, exact-version/public-field serving, same-key replay after response loss, process restart, and atomic read/receipt/audit evidence. Eight invariants and one denial-effect temporal property pass across 61,683 generated states (8,636 distinct, depth 15). The model treats transaction and row-lock serialization as atomic and explicitly excludes proof of PostgreSQL, SQLAlchemy, cryptographic correctness, and host integrity; see `spec/secura_disclosure/README.md`. It preserves the implementation's behavior that membership removal revokes active shares and that already disclosed plaintext cannot be recalled.

Continue expanding the models only when new code invariants require it. Tie every modeled action to the implementation and list assumptions/bounds; do not treat finite model success as proof of the implementation.

Use property-based tests for attenuation, canonicalization, conservation and idempotency, with reproducible failure seeds. Integration tests exercise real PostgreSQL transactions and independent client processes. Failure injection terminates processes at known boundaries and restarts them against preserved state. Browser tests inspect actual backend changes and subsequent resource access.

Formal results support specified invariants within the model. They do not constitute a machine-checked proof of all Python, libraries, cryptography or deployment code. Test quantity and coverage support review; neither is a sufficient security claim.

## 23. Repository evolution

Preserve the current source and upstream attribution. Add the product under clear new boundaries, then extract proven legacy utilities behind interfaces. Do not perform a wholesale rename/refactor before the first protected flow works.

```text
Secura/
  src/secura/
    domain/          # effects, authority, lifecycle, explicit errors
    kernel/          # prepare, approve, commit, dependency resolver
    identity/        # principals, credentials, sessions, revocation
    policy/          # typed rules, versions, decision explanation
    resources/       # projections, handles, finance, documents
    storage/         # repositories, unit of work, migrations
    protocol/        # NLIP codec, versioned schemas, conformance
    evidence/        # payloads, receipts, checkpoints, exports
    api/             # authenticated operator API and live events
    integrations/    # AG2, LangGraph, MCP compatibility
  apps/web/          # React operator application
  packages/client/   # Python reference client
  packages/verifier/ # independent CLI with no private keys
  tests/             # legacy regression plus separated new suites
  benchmarks/        # scenarios, baselines, ablations, evaluators
  formal/            # bounded model and assumptions
  infrastructure/    # Compose, isolation, backup/restore
  docs/              # decisions, threat model, contracts, guides
  paper/             # report, generated tables, source references
  [existing source directories retained during migration]
```

Domain/kernel modules depend on interfaces and typed data, not React, framework internals or HTTP requests. Framework code translates messages; resource plugins declare semantics; the kernel determines authority; storage enforces atomic persistence. Remove duplicated enforcement paths only after parity and migration evidence.

## 24. Delivery sequence and completion gates

These phases define dependency order, not time estimates. Every gate produces an executable result and updated evidence. UI and backend proceed from shared contracts after the first narrow end-to-end path is fixed.

| Phase | Work | Exit gate |
| --- | --- | --- |
| 0: Baseline/provenance | Freeze source, resolve license, map ownership, run existing checks, inspect failures | Reproducible existing demo; truthful capability inventory; upstream/new change ledger |
| 1: Contracts | Threat model, invariants, ADRs, strict effect/schema vectors, dependency rules, initial formal model | Reviewable security contract and executable negative contract tests |
| 2: First product slice | PostgreSQL, identity, one invoice, prepare/approve/commit/status, minimal UI and NLIP path | Independent client completes a payment and ledger mutation through real operator approval |
| 3: Execution correctness | Shared authority, mandatory versions, revocation, budgets, durable idempotency | Concurrency and crash schedules preserve S01-S09 |
| 4: Protected access | Scoped handles, projections, document resource/serving and disclosure control | Two applications use the same kernel; unauthorized read/share fails at resource endpoint |
| 5: Evidence | Transactional payloads, signing, export, retained checkpoints and verifier | Separate process verifies new run; tampering, incompleteness, rollback and fork rejection demonstrated against a separately retained checkpoint |
| 6: Interoperability | Official upstream client, AG2, LangGraph, reference agent, MCP bridge, UIUC adapter | Real HTTP exchanges, framework-independent semantics, no alternative privileged route |
| 7: Full product UI | Complete surfaces, design refinement, keyboard/mobile flows, live updates | Every supported operation works in browser against durable state |
| 8: Deployment/recovery | Local hardened Compose, TLS/secrets, quotas, migrations, backup/restore, pending-event recovery | Local TLS and migrations are verified; local per-source rate and concurrency limits pass HTTPS flood probes and recover to 200; a five-client 160-request HTTPS wave verifies the shared 128-request cap; the local recovery epoch gate rejects pending/stale state and the disposable recovery probe rotates restored credentials/authority. Complete only after isolation/bypass, production/distributed limits, offsite/retention backup, trusted-anchor reconciliation, and recovery-epoch operational review pass (same-host backup/restore smoke is implemented and verified) |
| 9: Evaluation | Deterministic/liveness/security lanes, baselines, ablations, live models, privacy profile | Fresh reproducible data with denominators, utility and limitations |
| 10: Release | Independent review, clean install, docs, report, author video and archive | Final commit/digests match the artifact and every advertised capability has evidence |

Private policy evaluation optimization, A2A, and additional connectors are explicit extensions that receive their own completion gates. They may not block or weaken the required core guarantees.

## 25. Release checklist

- [x] Source origin, licenses and original/new contribution boundaries are documented.
- [x] Both applications mutate and serve real local application state.
- [x] Native NLIP requests use pinned official models and pass protocol vectors.
- [x] Independent agents share one kernel and one authority contract.
- [x] Exact approvals and mandatory dependencies are enforced during commit.
- [x] Shared limits survive sibling concurrency without overspend.
- [x] Crash/retry/revocation tests inspect durable effects and historical outcomes.
- [ ] Protected data appears only in explicitly permitted projections/channels. The December 4 signed API/NLIP smoke checks the planted private canary across document metadata, releases, shares, version history and audit export; MCP/UI routes, logs and other resource families still need explicit coverage.
- [x] Agent containers cannot use alternate protected resource credentials/paths (reference, AG2, and LangGraph demo containers pass the boundary probe; hosted model and production orchestration remain open).
- [x] Every committed operation has durable recoverable evidence.
- [x] Independent verifier detects tampering, missing trust anchors, rollback and forked audit histories after a checkpoint is retained separately from the database.
- [ ] Operator UI completes legitimate, denied, stale, expired and recovery flows.
- [ ] Measured benchmarks report security, utility, latency, assumptions and errors.
- [x] Clean setup, backup/restore and documented supported platforms are verified for the declared hardened Compose target. December 4 fresh Windows-host install and isolated WSL2 invocation passed migrations, API smoke, and public official-client discovery (`docs/clean_install_smoke_20261204.json`); the WSL2 run used a new database volume but reused the Windows run's credentials/key. Same-host restore was verified on December 3. The deployment guide declares Windows PowerShell + Docker Desktop as the supported full Compose host; native Linux/macOS Compose deployment is not claimed.
- [ ] Submitted report, raw artifacts and author video refer to the same release.

Completion percentages must be computed against this checklist or phase gates with defined weights, never inferred from code size. A capability is complete only when its stated exit gate has reproducible evidence; code presence alone is insufficient.

## 26. Research narrative and demonstration

Opening question: what happens when an approved AI-agent action becomes unsafe between preparation and execution, or when several authorized agents race on shared authority?

Demonstration sequence:

1. Complete a legitimate multi-agent invoice payment. Show limited model-visible data, exact operator approval and the real ledger effect.
2. Reuse a stale approval after a vendor/resource change. Show no payment and a precise reason.
3. Race two otherwise valid delegated payments against a shared remaining budget. Show only the allowed committed outcome.
4. Terminate the response path after commit. Retry and show the same operation outcome, with no second payment.
5. Share a permitted document version and attempt unauthorized retrieval. Show actual serving behavior.
6. Export evidence and verify it from a separate process, including a changed-evidence example.

Use isolated synthetic state for all scenarios. A longer interactive reviewer mode permits editing actors, amounts, dependencies, timing and concurrency. The short author video uses selected scenarios; the repository contains all reproduction commands.

Proposed report argument: protected data alone is insufficient if execution authority becomes stale; a reusable NLIP boundary can bind authority and dependencies to actual local effects; demonstrate correctness, usefulness and cost. Final claims follow results, including negative findings.

## 27. Sources and review notes

Local evidence: README; docs/paper_to_code.md; docs/configuration.md; docs/release_notes.md; gateway/handles.py; gateway/tx_store.py; gateway/audit.py; common/canonical.py; common/delegation_token.py; executor_server/server.py; experiment and adapter guides. AXIOM design proposal: `C:/Users/shobh/Downloads/AXIOM_Complete_Application_Architecture.pdf` (proposal, not implementation evidence).

Primary external references reviewed for this plan:

- Hackathon brief/rubric: https://safe-ose.github.io/hackathons.html
- Official SDK: https://github.com/nlip-project/nlip_sdk
- Official server: https://github.com/nlip-project/nlip_server
- Official client: https://github.com/nlip-project/nlip_client
- UIUC extension framework: https://github.com/systemsecurity-uiuc/NLIP-security-extensions
- ECMA-434: https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf
- PostgreSQL isolation: https://www.postgresql.org/docs/current/transaction-iso.html
- NLIP State Integrity: https://github.com/ai-naymul/nlip-state-integrity
- NLIP-Warrant: https://github.com/onepolymath/nlip-warrant
- IBTC: https://github.com/trassiewei/intent-bound-cosigning
- ActionGuard: https://github.com/indum8/ActionGuard
- ProvGate: https://github.com/BlackBeard009/provgate
- Tether: https://github.com/KSMubasshir/tether
- NLIP Receipts: https://github.com/cirwel/nlip-receipts
- Guard-NLIP: https://github.com/saad484/SafeOSE27-Guard-NLIP
- Maris: https://github.com/jiancui-research/safeose27-maris-artifact
- ALFRED: https://github.com/AmanurRahman101/ALFRED

Record immutable commits and artifact hashes when implementing comparisons. Repository content can change. Two pinned competitor demo outputs are now recorded in `docs/COMPETITIVE_REVIEW_SAFE_OSE_2027.md`; no competitor benchmark suite has yet been independently reproduced, and no comparative superiority claim is established.
Standards review (December 3, 2026): official ECMA-430/431 text confirms case-insensitive NLIP field handling, token echo, control responses, English text minimum support, and `POST /nlip`; ECMA-434 requires Profile 1 for a conformance claim, including TLS and a public ethical-development statement. `docs/NLIP_CONFORMANCE.md` records the current implementation-to-standard matrix and explicit gaps. `ETHICS.md` is now present; production TLS termination, distributed client rate/concurrency limits, security disclosure/update policy, full modality/property vectors, independent interoperability, and final profile evidence remain open. Secura explicitly does not claim full protocol or profile conformance.









