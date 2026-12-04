# Agent integrations

[← Documentation](README.md)

## Secura protected-resource MCP bridge

Secura exposes its protected-resource workflow to MCP hosts through the official Python SDK. The bridge is a transport adapter to the existing REST API; it does not contain a second authorization or accounting implementation. Its tools cover invoice discovery, invoice projection, payment/reversal preparation, operation status, payment commit, signed-receipt retrieval, authorized document discovery, and projected document release.

The bridge uses one dedicated agent bearer token held in the MCP process environment. Do not configure an administrator or approver token for an agent. There is deliberately no MCP approval tool: a separate approver must use the operator interface/API, and Secura rechecks that approval and live authority during commit.

Install the project dependencies and configure the MCP host using [`mcp_secura_config.example.json`](../mcp_secura_config.example.json). Replace both absolute paths and `REPLACE_WITH_A_DEDICATED_AGENT_TOKEN`; do not commit the resulting host configuration. Start the Secura API first. Keep the API URL on loopback for local HTTP, or use HTTPS for a remote API; the bridge refuses a bearer token over non-loopback HTTP and does not follow redirects.

The bridge returns stable structured denials for HTTP authorization/policy failures and bounded timeout/unavailable errors. Document release returns the allowed plaintext projection to the model caller; only fields included by the owner-defined projection policy are returned. Revocation cannot retract a projection already released to a caller.

This adapter requires the [official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) 2.x line. The SDK uses stdio for local host-launched servers and Streamable HTTP for hosted servers; this integration currently targets stdio. It speaks the same REST operation contract as the console and does not create a second policy path.

## Shared Python API client and framework tools

`secura.client.SecuraClient` is the shared typed reference client for framework adapters. It reads `SECURA_API_BASE_URL` and `SECURA_AGENT_TOKEN`, requires HTTPS outside loopback, disables redirects, uses bounded HTTP timeouts, and delegates authorization and protected effects to the Secura API. The framework adapters are optional and are not installed by the default runtime requirements. From the repository root, install one or both:

```bash
python -m pip install -e .
python -m pip install -r integrations/ag2/requirements.txt
python -m pip install -r integrations/langgraph/requirements.txt
```

Configure a dedicated agent token and API URL in the process environment. Never pass an approver or administrator credential to an agent process. For loopback development, `http://127.0.0.1:8000` is accepted; remote APIs require HTTPS.

AG2 functions are directly attachable to an `Agent`:

```python
from ag2 import Agent
from integrations.ag2.secura_tools import create_secura_tools

agent = Agent(name="SecuraAgent", tools=create_secura_tools())
```

LangGraph returns `BaseTool` objects usable by `ToolNode` or a LangChain agent:

```python
from integrations.langgraph.secura_tools import create_secura_tools
from langgraph.prebuilt import ToolNode

tools = create_secura_tools()
tool_node = ToolNode(tools)
```

Both adapters expose invoice/document discovery, exact payment or reversal preparation, status, commit, receipt retrieval, and authorized document release. They deliberately expose no approval function. A separate operator must approve through Secura's authenticated control plane; commit then rechecks that decision, the current capability chain, resource versions, budgets, and operation binding. AG2 applies a 15-second tool-call timeout while Secura's HTTP client retains its shorter bounded transport timeout. The HTTP timeout remains important for cancellation and side-effect recovery.

Focused tests exercise AG2 registration and forwarding, LangGraph execution through a compiled `StateGraph`/`ToolNode`, absence of any approval tool, and the shared client boundary. They use a fake API client and require no model/provider key; the separate MCP live smoke verifies the real API/PostgreSQL execution path.

## Legacy research runtime MCP

Install the [local runtime](quickstart.md) and start the services before connecting the client:

```bash
source .venv/bin/activate
bash scripts/dev_up.sh
```

Copy the server entry from [`mcp_config.example.json`](../mcp_config.example.json) into your MCP client's configuration. Replace `REPLACE_WITH_REPO_ABSOLUTE_PATH` with the actual repository path.

The stdio entry point is:

```bash
bash scripts/launch_mcp_gateway.sh
```

The launcher uses `SECURECLAW_PYTHON` when explicitly set, otherwise the repository's `.venv/bin/python` if present, then `python` from the client's `PATH`. This lets desktop clients use the standard installation without inheriting an activated terminal environment. For a virtual environment elsewhere, add `SECURECLAW_PYTHON` with its absolute interpreter path to the MCP server's `env` configuration.

Keep the client's normal permissions and sandbox settings. This exposes SecureClaw's mediated tools; it does not disable any other tools in the client.

If you change the policy or executor ports, update the corresponding URLs in the MCP configuration. The HTTP gateway bearer token is specific to HTTP transport; the MCP stdio process is launched locally by the client.

## HTTP

The local stack exposes the HTTP gateway on `127.0.0.1:8765` by default. The [runtime validation script](../scripts/validate_runtime.py) demonstrates authenticated requests and operation sequencing. The [agent client](../agent/mcp_client.py) provides the local demo's client implementation.

Preserve the caller, session, reference, and transaction bindings across requests. See [configuration](configuration.md) for endpoint and state settings.

## OpenClaw and NanoClaw

| Integration | Source | Launcher |
| --- | --- | --- |
| OpenClaw | [`integrations/openclaw_plugin/`](../integrations/openclaw_plugin/) | [`scripts/run_openclaw.sh`](../scripts/run_openclaw.sh) |
| NanoClaw / Claude Agent SDK | [`integrations/nanoclaw_runner/`](../integrations/nanoclaw_runner/) | [`scripts/run_nanoclaw.sh`](../scripts/run_nanoclaw.sh) |

These optional integrations require their respective client installations and provider configuration. Model calls can incur charges. They are separate from the credential-free Python demo; their compatibility with current client versions is not established by the local runtime tests.

The adapters retain some `mirage_ogpp` file and configuration names from the original runtime. Those names identify the supplied integration entry points and are not additional dependencies.
