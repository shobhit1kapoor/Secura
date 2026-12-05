# Secura operator console

This React application is the browser console for Secura's local, PostgreSQL-backed protected-resource runtime. It uses the same authenticated API and policy services as the NLIP and MCP paths; it does not keep an independent copy of operation state.

## Run the complete stack

For a reproducible local deployment with synthetic data, TLS, PostgreSQL, and the API, follow the [Secura Compose guide](../docs/SECURA_COMPOSE.md). The recommended console URL is `https://localhost:8443` after the stack is healthy. Create the demo identities once with the documented `seed-demo` command. The generated tokens are local credentials and should not be committed or shared.

## Run the frontend during development

The Vite server proxies API, NLIP, health, and readiness requests to the backend. Start the Compose API first, then configure the development proxy to use the local TLS gateway and its exported certificate:

```powershell
$env:SECURA_API_TARGET = 'https://localhost:8443'
$env:NODE_EXTRA_CA_CERTS = "$env:LOCALAPPDATA\Secura\compose-runtime\secura-local-root.crt"
npm ci
npm run dev -- --host 127.0.0.1
```

Open the loopback URL printed by Vite. Node verifies the gateway certificate using the local CA; do not disable TLS verification. Clear the variables when finished if you do not want them in the current PowerShell session.

For a production bundle:

```powershell
npm ci
npm run build
```

The build runs TypeScript project checks before Vite creates `dist/`. The Compose web image uses this same production build.

## Vercel frontend with a separate API host

Set the Vercel project root to `web`, use the Vite framework preset, install with `npm ci`, build with `npm run build`, and publish `dist/`. Set `VITE_SECURA_API_BASE_URL` to the backend's HTTPS origin, with no path suffix, before building. This value is public browser configuration; do not put credentials in it. Vite embeds it in the built JavaScript, so create a new deployment after changing it.

On the backend, set `SECURA_CORS_ORIGINS` to the exact Vercel frontend origin, for example `https://secura-demo.vercel.app`. Add each required preview origin explicitly. Wildcards, URL paths, and credentials in this setting are rejected. Keep browser requests on HTTPS and leave bearer tokens in the existing authorization header.

## Workspace areas

- **Overview:** current API/database readiness, approvals, tenant invoices, shared payment budget, and recent operations.
- **Approvals:** inspect the exact prepared effect, approve or deny it, and see the resource versions and effect digest.
- **Finance:** manage synthetic vendors and invoices, prepare payments/reversals, inspect balanced journal postings, and reconcile account balances.
- **Operations:** inspect durable operation state and independently verify/download signed execution receipts.
- **Documents:** create immutable versions, manage teams and recipient-bound shares, release schema-limited projections, and verify disclosure receipts.
- **Capabilities:** inspect signed authority, parent/child scope, budget consumption, expiry, and revocation.
- **Identity and Integrations:** view the authenticated principal and the advertised NLIP action assurance profiles.
- **Evidence:** create signed audit checkpoints, export event chains, and verify them in the browser before downloading.

Role-based access is enforced by the API. The frontend keeps the entered bearer token in React memory for the current tab and clears it on sign-out; it does not persist the token in local storage. The notification/activity panel reads live approval and operation data from the authenticated endpoints. The runtime indicator polls `/ready` and shows an unavailable state when the API or database is not ready.

## Scope and safety

This is a local development preview. Finance values and documents are synthetic; payment effects update only the local ledger. The interface does not make arbitrary remote side effects atomic and cannot recall data already delivered to a recipient. See the root [README](../README.md), [deployment guide](../docs/SECURA_COMPOSE.md), [NLIP conformance status](../docs/NLIP_CONFORMANCE.md), and [ethics and limitations](../ETHICS.md) for the implementation boundary.
