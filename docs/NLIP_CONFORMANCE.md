# Secura NLIP conformance status

Status: standards-informed development implementation; **Secura does not currently claim full ECMA-430, ECMA-431, or ECMA-434 conformance**. This matrix separates implemented behavior from requirements that still need runtime and deployment evidence.

The normative references are [ECMA-430 (NLIP)](https://ecma-international.org/publications-and-standards/standards/ecma-430/), [ECMA-431 (NLIP over HTTP/HTTPS)](https://ecma-international.org/publications-and-standards/standards/ecma-431/), and [ECMA-434 (NLIP security profiles)](https://ecma-international.org/publications-and-standards/standards/ecma-434/). This document describes Secura's application contract carried by those protocol messages; `secura.*.v1` labels are Secura-defined labels, not standard NLIP actions.

## Protocol boundary

| Requirement or behavior | Current implementation | Evidence / remaining work |
| --- | --- | --- |
| ECMA-431 POST endpoint | `POST /nlip` is the advertised endpoint; `/nlip/` remains available for compatibility. | Both routes have request tests. On December 4, the separate official Python `nlip_client` at commit `b91edb72a387882ecdc912d5949e707d4727b203` completed certificate-verified HTTPS discovery through the local Compose gateway, received all 19 actions, and round-tripped its conversation token. Reproduce with `scripts/smoke_secura_official_nlip_client.py`. The upstream client has no transport-header option, so this proves public discovery interoperability only; authenticated protected-action interoperability remains open. |
| Case-insensitive envelope and submessage field names | The ingress layer canonicalizes NLIP field names before the pinned `nlip-sdk` model parses them. | Uppercase and mixed-case fields are covered. Case collisions are rejected. |
| Ambiguity and resource bounds | Duplicate/case-colliding JSON members, unknown envelope/submessage members, ambiguous authorization or body-framing headers, requests above 1 MiB, and JSON nesting above 64 levels are rejected before SDK parsing. | A versioned ECMA-430/431 raw-wire corpus lives in `tests/vectors/nlip/ecma430_431_wire_vectors.json`; property-based fuzzing remains open. |
| Token submessage semantics | Every input token submessage is returned unchanged; the SDK's conversation-token correlation behavior remains active. | Authentication-token echo is tested. Add multiple-token, duplicate-token, and full round-trip vectors. Echoed tokens are never used as Secura identity. |
| Control messages | A control request receives a response whose `MessageType` is `control`. Secura returns a stable unsupported-transfer-control response because it has no out-of-band binary upload endpoint. | Control handling is tested. Add control negotiation vectors for any future optional transfer endpoint. |
| Required text/English support | Non-Secura message formats receive an English text notice describing the supported Secura action format and discovery action. | Text/English fallback is tested. Test every standard modality and unsupported format behavior. |
| Secura application schema | Discovery reports `secura-actions.v1`; action labels are versioned and each has an explicit field allowlist. The canonical request envelope and all 19 action payloads are described in [`spec/nlip/secura-actions.v1.schema.json`](../spec/nlip/secura-actions.v1.schema.json). | `tests/test_secura_nlip_contract.py` checks the schema against the live allowlist and required fields extracted from the implementation, validates one well-typed request per action, and checks rejection of missing and unknown fields. A stable, versioned error catalog remains open. |
| JSON content types | Secura actions require a JSON object in `structured/JSON`; valid array, numeric, boolean, and null JSON content receives an English NLIP application notice, and token submessages are echoed on that path. | This compatibility behavior is tested. Full coverage of every standard modality and content representation remains open. |
| HTTP deployment transport | The reference client requires HTTPS outside loopback and validates certificates using the standard requests behavior. The application server itself is plain HTTP and relies on deployment termination. The Compose gateway terminates HTTPS with a locally generated Caddy CA; the API and web services are not host-published. | Host-side certificate-verified requests to `/ready`, `/nlip` discovery, and `/` returned 200 through `https://localhost:8443` on December 3, 2026. This is a local development deployment, not a public production endpoint or a full profile claim. |

## ECMA-434 security profile evidence

ECMA-434 makes Agent Security Profile 1 mandatory for a conforming NLIP deployment. Profiles 2 and 3 add objectives. Current evidence is implementation evidence only, not a conformance claim.

| Security objective | Current evidence | Gap before a profile claim |
| --- | --- | --- |
| Profile 1: encrypted transport with message integrity | Local Compose terminates HTTPS at Caddy and uses a local CA. Certificate verification succeeded with the exported CA bundle. | Provide a production DNS certificate/deployment path, verify externally trusted certificate rotation, and complete the remaining profile evidence before making a conformance claim. |
| Profile 1: client authenticates the Secura agent | The local client can verify `localhost` against the exported CA bundle; certificate checks are not disabled. | Document and verify deployment identity and trust/rotation for a named non-local endpoint. |
| Profile 1: ethical-by-design statement | [ETHICS.md](../ETHICS.md) states intended use, human control, safety, fairness, and known limits. | Review against the final product behavior and publish with release documentation. |
| Profile 2: client authentication | Bearer credentials resolve to active, tenant-scoped principals; only token digests are persisted. | Document token lifecycle, revocation latency, and credential rotation for a named deployment. |
| Profile 2: client authorization | Role, tenant, capability ancestry, action, resource, expiry, revocation, budget, approval, and current resource state are checked at protected execution. | Complete the operator evidence walkthrough and broaden independently reproducible authorization tests. |
| Profile 2: privilege misuse prevention | Agent tools omit approval/admin authority; commit revalidates the separate approver and bound effect. | Exercise the deployed multi-agent chain and test confused-deputy cases across every integration. |
| Profile 2: traceability and audit | Transactional hash-chain events, signed checkpoints, operation receipts, and offline verifiers exist. | Add external trust anchoring, retention/recovery evidence, and cross-agent request correlation. |
| Profile 2: throttling and DoS resistance | The local Caddy-to-NGINX admission hop enforces 100 requests/second with burst 200 per source, 32 concurrent requests per source, 128 global concurrent requests, and a 1 MiB body limit. The latest `verify-admission` run sent 600 HTTPS requests at concurrency 8: 284 received 429 and 316 completed. A separate 96-request streamed-upload wave at concurrency 64 stayed below the rate burst: 32 received 429 at the per-source connection ceiling and 64 reached the application and were rejected as invalid NLIP input. Spoofed source-IP headers did not bypass the per-source checks; readiness recovered to 200 after the per-source floods. A separate `verify-global-admission` run verified five distinct Compose source IPs and offered 160 simultaneous streamed requests through Caddy and observed 128 application responses plus 32 global-limit 429s. | Local single-gateway/single-admission-instance evidence, including the global ceiling across multiple local client addresses. Distributed limits, production client identity, upstream flood behavior, and availability under larger attacks remain open. |
| Profile 2: data governance and privacy | Resource-owned projections, exact-version shares, and bounded read quotas exist. | Publish retention/deletion policy, inspect browser evidence workflows, and test cross-channel cumulative disclosure. |
| Profile 2: secure-by-design disclosure | This matrix and [the project README](../README.md) describe current product boundaries; [ETHICS.md](../ETHICS.md) covers intended use. | Add a maintained `SECURITY.md`, vulnerability-reporting path, dependency/update policy, and release-specific disclosure. |
| Profile 3: prompt-injection prevention | SecureClaw-derived input/output mediation and deterministic protected-effect checks exist. | Evaluate indirect injection through all NLIP, MCP, framework, memory, and output paths against adaptive attacks. |
| Profile 3: runtime behavior controls | Capability limits, approval, immutable operation binding, and transaction checks bound protected effects. | Complete adapter-bypass tests, operator-visible failure behavior, and production recovery tests. |
| Profile 3: information leakage | Document projection, redaction, disclosure receipts, and a separate `DOCUMENT_READ` budget exist. | Test sensitive-value leakage through every output, memory, audit, inter-agent, and error channel. |

## Reproducible local checks

The focused protocol suites are `tests/test_secura_nlip_wire.py` and `tests/test_secura_nlip_contract.py`. They use the pinned official Python SDK/server models and FastAPI's real ASGI test client; the contract suite checks the published JSON Schema against the implementation. The PostgreSQL end-to-end workflow is `scripts/smoke_secura_api.py`; it exercises REST and NLIP through the common kernel against a live local database.

To repeat the external-client discovery check, clone and pin the official client, then pass its source directory and the reviewed local CA:

```powershell
$client = Join-Path $env:TEMP "nlip-client"
git clone https://github.com/nlip-project/nlip_client.git $client
git -C $client checkout b91edb72a387882ecdc912d5949e707d4727b203
$ca = Join-Path $env:LOCALAPPDATA "Secura\compose-runtime\secura-local-root.crt"
python scripts/smoke_secura_official_nlip_client.py --client-source $client --ca-bundle $ca
```

Current evidence on December 4, 2026: twelve focused NLIP wire tests pass; the PostgreSQL REST/NLIP application smoke passes; and the pinned upstream client completes certificate-verified discovery through the local Compose gateway. The test matrix does not establish full ECMA conformance, production TLS operations, authenticated calls from that upstream client, all standard modalities, or any ECMA-434 profile claim.
