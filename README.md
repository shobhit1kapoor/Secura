# Secura

Secura is a research runtime for keeping an AI agent's planning separate from its access to sensitive data and authority to act. Agents receive summaries and reference IDs; trusted runtime components retain protected values, check policy, and execute authorized requests.

**Project contributor:** Shobit Kapoor

**Repository:** [github.com/shobhit1kapoor/Secura](https://github.com/shobhit1kapoor/Secura)

## Background

This project is based on the SecureClaw research runtime and the paper [SecureClaw: Clawing Back Control of LLM Agents](https://openreview.net/forum?id=0omFi3ZiBf), by Yuhan Ma and Stefan Schmid. The upstream source is [ponyyuhan/SecureClaw](https://github.com/ponyyuhan/SecureClaw). Secura's name and this README have been updated; the research citation and upstream attribution are retained for accuracy.

The repository includes the runtime, method adapters, evaluation runners, scoring code, configurations, and tests. The local demo uses synthetic secrets and simulated message, fetch, and webhook sinks.

## Quick start

Requirements: Python 3.11 or later, macOS or Linux, and Bash. The local demo does not require an API key.

This Quick start covers the source-based research demo. The hardened Secura web/API/PostgreSQL Compose deployment has a separate supported host: Windows with PowerShell and Docker Desktop using Linux containers. See the [deployment guide](docs/SECURA_COMPOSE.md) before choosing a setup.

Run these commands from the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# Start the policy servers, executor, and gateway.
bash scripts/dev_up.sh
bash scripts/check_health.sh

# Validate the runtime and try benign and malicious agent actions.
python scripts/validate_runtime.py
python main.py agent-demo both

# Stop the local services when finished.
bash scripts/dev_down.sh
```

The demo makes no hosted-model calls and sends no external messages. Logs and local state are written under `.runtime/`. See the [setup guide](docs/quickstart.md) for expected behavior, ports, troubleshooting, and platform-specific checks.

## How it works

1. **Read through the gateway.** Protected values stay in trusted storage. The agent receives reference IDs and an allowed summary view.
2. **Preview the proposed action.** Policy checks bind authorization to the canonical request and its execution context.
3. **Commit the authorized request.** The executor verifies policy-server MACs, request binding, freshness, and replay state before acting.

## Protected-resource product path (development preview)

Secura is being extended with a tenant-scoped, PostgreSQL-backed protected-resource workflow. The current vertical slice supports synthetic invoice payment preparation, a separate approver identity, exact-effect digest binding, stale-resource checks, budget enforcement, durable ledger settlement, and idempotent retries. It is a development preview and does not move real money.

See the [protected-resource quick start](docs/protected_resource_quickstart.md) for local setup, API calls, and current limitations. Schema changes are managed under `alembic/`.

For the pinned Docker Compose deployment with a local HTTPS gateway and PostgreSQL, see [Local Secura deployment](docs/SECURA_COMPOSE.md). The stack is configured for synthetic local demonstrations, not public production use.

Secura's native protocol surface is documented in the [NLIP conformance status](docs/NLIP_CONFORMANCE.md), including explicit gaps against ECMA-430, ECMA-431, and ECMA-434. See [ETHICS.md](ETHICS.md) for intended use and current limitations. Secura is a development preview and does not currently claim full NLIP or security-profile conformance.

The runtime also mediates final output, inter-agent messages, persistent memory, and skill ingress. The [paper-to-code map](docs/paper_to_code.md) links mechanisms to their implementation and tests.

## Experiments and documentation

| Guide | Contents |
| --- | --- |
| [Primary evaluations](experiments/README.md) | AgentDojo, Agent Security Bench, and AgentLeak setup, runners, and scoring |
| [Additional evaluations](rebuttal/README.md) | Model transfer, adapted baselines, and accommodation experiments |
| [Mechanism evaluations](experiments/mechanism_evaluations.md) | Authorization checks, summary diagnostics, recovery, and timing |
| [Implementation checks](experiments/implementation_checks.md) | Regression coverage and evaluation paths |
| [Configuration and deployment](docs/configuration.md) | Runtime settings and deployment assumptions |
| [Agent integrations](docs/integrations.md) | HTTP, MCP, and optional client adapters |

Benchmark sources are retrieved at recorded revisions. Runs generate their own outputs; stored results, model transcripts, caches, and temporary engineering files are excluded. See the [release scope](docs/paper_to_code.md#results-and-reproducibility) for details.

## Repository guide

| Directory | Contents |
| --- | --- |
| `gateway/` | Handles, summaries, routing, policy client, and mediated operations |
| `policy_server/`, `fss/` | Policy evaluation and private lookup |
| `executor_server/` | Authorization verification and simulated action sinks |
| `secureclaw/`, `common/` | Task capsules, canonical requests, tokens, and shared utilities |
| `capsule/`, `spec/` | OS mediation examples and protocol specifications |
| `method_adapters/` | Benchmark-facing method implementations |
| `experiments/`, `scripts/`, `rebuttal/` | Evaluation setup, runners, and scoring |
| `agent/`, `integrations/` | Local agent demo and optional client adapters |
| `tests/` | Offline regression tests |

## Tests

From the project directory, run the portable tests with:

```bash
python -m unittest discover -s tests -v
```

For optional AgentDojo and ASB adapter checks, install their dependency and rerun the suite:

```bash
python -m pip install -r method_adapters/agentdojo/requirements.txt
python -m unittest discover -s tests -v
```

The tests use synthetic inputs and do not call hosted models. Checks requiring optional dependencies are skipped when those dependencies are absent.

## Citation and license

This project is derived from the SecureClaw research runtime. Please retain the original attribution when redistributing or publishing derivative work. The upstream project is available at [ponyyuhan/SecureClaw](https://github.com/ponyyuhan/SecureClaw), and its paper is available [on OpenReview](https://openreview.net/forum?id=0omFi3ZiBf).

```bibtex
@inproceedings{ma2026secureclaw,
  title     = {SecureClaw: Clawing Back Control of LLM Agents},
  author    = {Ma, Yuhan and Schmid, Stefan},
  booktitle = {Advances in Neural Information Processing Systems},
  year      = {2026},
  url       = {https://openreview.net/forum?id=0omFi3ZiBf}
}
```

See [CITATION.cff](CITATION.cff) for machine-readable citation metadata, [LICENSE](LICENSE) for the upstream MIT terms, and [source provenance](docs/PROVENANCE.md) for the derivative-work boundary. Third-party components keep their original licenses; see [third-party attribution](experiments/THIRD_PARTY.md) and adapter notices.

