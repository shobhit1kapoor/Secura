# HTTPS deployment decision

**Recorded:** December 4, 2026

**Status:** Decision recorded; public deployment not started

## Decision

Keep the current Caddy local CA for single-computer development. For a judge-accessible demo, deploy the complete Secura stack behind a domain we control and use a publicly trusted HTTPS certificate. The browser should visit that domain; deployment does not make `https://localhost:8443/` publicly trusted.

Do not disable TLS verification or use Chrome's warning bypass as a fix.

## Current local Chrome warning

The local Compose gateway uses Caddy's private local CA. Windows does not currently trust that CA, so Chrome displays a privacy warning. The exported certificate at `%LOCALAPPDATA%\Secura\compose-runtime\secura-local-root.crt` was checked against the running Caddy root certificate; its SHA-256 fingerprint is `07088892D02B0971FEDD745CF02DC8EBBAE385282F4882F0EE0729A607E9B410`.

For local use, the documented `trust-ca` action adds the local root to the current Windows user's trusted roots. Review the fingerprint before trusting it. The existing setup instructions are in [SECURA_COMPOSE.md](SECURA_COMPOSE.md#start). Alternatively, a client can be configured to trust this CA explicitly while keeping certificate and hostname verification enabled.

## Public demo requirements

Before making the app reachable from the internet:

- Choose a host that can run the full Compose stack, a domain we control, and an owner for the account and DNS records.
- Configure the public Caddy endpoint for that domain and use a publicly trusted ACME certificate. DNS must point to the host and the certificate challenge/HTTPS networking must work.
- Persist Caddy's certificate data and Secura's database and runtime state; provide backups and a tested recovery procedure.
- Keep PostgreSQL and internal services private. Publish only the HTTPS gateway.
- Review authentication, demo credentials, secret handling, access limits, monitoring, and recovery for the public environment. Use synthetic demo data.
- Validate the deployment from a clean browser with normal certificate verification, and re-run readiness, authentication, and end-to-end demo flows against the deployed URL.

The current Compose guide targets a local demonstration and explicitly does not claim production readiness. Public TLS operations, offsite recovery, and deployment-specific operational review remain open; see [SECURA_COMPOSE.md](SECURA_COMPOSE.md) and the [hackathon master plan](SECURA_HACKATHON_MASTER_PLAN.md).

## Next step

Prepare a deployment-specific Compose/Caddy configuration after the domain and hosting environment are selected. Do not put deployment credentials, local CA private keys, or runtime secrets in Git.
