# Secura protected-resource runtime (development preview)

This adds a PostgreSQL-backed, tenant-scoped payment workflow to the existing research runtime. It uses synthetic records and does not connect to a bank or move real money.

## Start on Windows PowerShell

Run these commands from the Secura project directory. Python 3.11+, Docker Desktop, and the dependencies in `requirements.txt` are required.

```powershell
python -m pip install -r requirements.txt
docker compose -f docker-compose.secura.yml up -d --wait
$env:SECURA_DATABASE_URL = "postgresql+psycopg://secura:secura-local-only@127.0.0.1:55432/secura_demo"
$env:PYTHONPATH = (Join-Path (Get-Location).Path "src")
python -m alembic upgrade head
$env:SECURA_BOOTSTRAP_ENABLED = "1"
python -m secura.bootstrap
```

The bootstrap command is for a fresh local database only. It refuses to seed a database that already has principals and prints one-time local tokens for the Procurement Agent, Operations Agent, approver, and workspace administrator. Keep them local; do not put them in source control or a screen recording. Save the agent and approver values for the payment flow; use the administrator token to issue root capabilities and the Procurement Agent token to delegate a narrower child grant.

The local signing key is created once under `.runtime/` and is excluded from source control. Public verification keys are retained in `.runtime/secura-verification-keys/`; back up the private key and public registry with the database. The registry is append-only in this preview, and the API can return the active key or look up a retained key by ID.

Prepare a local key rotation without changing the key used by the running service:

```powershell
$newKey = Join-Path (Get-Location).Path ".runtime/secura-ed25519-next.key"
python scripts/prepare_secura_key_rotation.py $newKey
```

Review and securely back up the new key, distribute its public verification key, then set `SECURA_SIGNING_KEY_PATH` to the new private-key path for every API/worker process and restart those processes together. Existing grants and receipts remain verifiable through the retained public-key registry. This helper does not activate or retire keys, revoke trust in a compromised key, encrypt private keys, or coordinate a KMS; apply the deployment's backup, activation, and retirement policy separately.

Start the API in the same shell, after saving the printed tokens:

```powershell
python -m uvicorn secura.api:app --host 127.0.0.1 --port 8000
```

Start the web console in another shell with `cd web; npm install; npm run dev`. Vite forwards `/api` and `/nlip` requests to the local API. Use the console's Capabilities view to issue a root grant as administrator, delegate attenuated authority as an agent, inspect signed claims and budget use, or revoke a grant. Then sign in with the agent token to request an invoice payment, sign out and use the approver token to approve or deny it, then return to the agent identity to commit an authorized operation from Operations. The backend binds the selected capability to the payment and rechecks its ancestry and remaining budget at commit.

In a second PowerShell window, set the printed values and check readiness:

```powershell
$agent = "<printed agent token>"
$admin = "<printed workspace administrator token>"
$secondAgent = "<printed operations agent token>"
$approver = "<printed approver token>"
Invoke-RestMethod http://127.0.0.1:8000/ready
Invoke-RestMethod http://127.0.0.1:8000/api/v1/invoices/invoice-001 -Headers @{ Authorization = "Bearer $agent" }
```

## Exercise the protected action

The agent prepares an operation. The returned digest identifies the exact invoice, amount, currency, vendor destination, and resource versions shown in the approval request.

```powershell
$headers = @{ Authorization = "Bearer $agent" }
$prepared = Invoke-RestMethod http://127.0.0.1:8000/api/v1/payments/prepare -Method Post -Headers $headers -ContentType "application/json" -Body '{"invoice_id":"invoice-001","idempotency_key":"local-demo-invoice-001"}'
$prepared
```

The approver authorizes that prepared operation. The original agent commits it. Repeating commit returns the same durable result, and repeating prepare with the same key returns the same operation.

```powershell
$operationId = $prepared.id
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/payments/$operationId/approve" -Method Post -Headers @{ Authorization = "Bearer $approver" }
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/payments/$operationId/commit" -Method Post -Headers $headers
Invoke-RestMethod http://127.0.0.1:8000/api/v1/payments/$operationId -Headers $headers
```

The first invoice is $1,250.00 USD in the synthetic tenant. The ledger and shared budget update in the same database transaction as settlement. The operation is blocked if approval is missing, the invoice or vendor changed after preparation, or the tenant budget would be exceeded.

### Inspect the finance accounts and journal

The tenant has a currency-bound budget and named ledger accounts. Opening balances establish operating cash, invoice expense, accounts payable and equity. A committed payment debits accounts payable and credits operating cash; both postings, the two resulting account balances, invoice settlement, budget use, capability consumption, operation and signed receipt commit together. The database rejects journal edits and checks that postings balance and account balances reconcile before a transaction can commit.

Approvers and admins can inspect the account and journal views in Finance or through REST:

```powershell
$accounts = Invoke-RestMethod http://127.0.0.1:8000/api/v1/finance/accounts -Headers @{ Authorization = "Bearer $admin" }
$journal = Invoke-RestMethod http://127.0.0.1:8000/api/v1/finance/ledger -Headers @{ Authorization = "Bearer $admin" }
$accounts | Format-Table code, currency, balance_minor
$journal | Select-Object entry_kind, operation_id, debit_minor, credit_minor, balanced
```

Account and journal reads are tenant scoped and reserved for operator identities. `balance_minor` is always in the account's listed currency. Budget currency must match each invoice; the API rejects a mismatched payment before preparation.

### Manage vendors and create invoices

An administrator can create synthetic vendors and invoices in Finance. Vendor changes carry an expected version; if a destination changes after an agent prepares a payment, commit rejects the stale operation. Invoice creation is idempotent and writes a debit to invoice expense and a credit to accounts payable in the same transaction. The journal entry links back to the invoice. Vendor destinations are returned only to administrators.

```powershell
$vendor = Invoke-RestMethod http://127.0.0.1:8000/api/v1/vendors `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body '{"name":"Contoso Parts","destination":"synthetic-contoso-001","idempotency_key":"local-demo-vendor-create-001"}'
$invoice = Invoke-RestMethod http://127.0.0.1:8000/api/v1/invoices `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body (ConvertTo-Json @{ vendor_id = $vendor.id; amount_minor = 8450; currency = "USD"; idempotency_key = "local-demo-invoice-create-001" })
$invoice
```

Use the returned invoice ID when an administrator issues the agent's `invoice.pay` grant. Repeating either create request with the same key and identical content returns the original record; a different effect with that key is rejected.

### Reverse a synthetic payment

A reversal is a new protected operation. The admin must issue the agent a separate capability containing `invoice.reverse` for the invoice. After a payment commits, the agent can request a reversal against its operation ID; a separate approver must approve it before the agent commits. The runtime checks the original signed receipt and posts a second balanced journal entry. It marks the invoice reversed, restores the local cash/payables balances, and removes the amount from net budget exposure. This models local accounting only and does not reverse an external bank transfer.

```powershell
$reversal = Invoke-RestMethod http://127.0.0.1:8000/api/v1/payments/reversals/prepare `
  -Method Post -Headers $headers -ContentType "application/json" `
  -Body (ConvertTo-Json @{ original_operation_id = $operationId; idempotency_key = "local-demo-reversal-001" })
$reversalId = $reversal.id
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/payments/$reversalId/approve" `
  -Method Post -Headers @{ Authorization = "Bearer $approver" }
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/payments/$reversalId/commit" `
  -Method Post -Headers $headers
```

NLIP exposes the same preparation as `secura.operation.reverse.prepare.v1`, with `original_operation_id` and `idempotency_key`. Approval, commit, status and receipt retrieval use the regular operation actions; the signed reversal receipt records `action: invoice.reverse` and the original operation ID.

## Release a bounded document projection

The fresh demo includes `vendor-review-q4`, with synthetic confidential source fields and a fixed projection that intentionally omits them. The Procurement Agent receives three `DOCUMENT_READ` release units; these units cannot be confused with USD cents or delegated into payment authority. In an existing demo database, run `python scripts/enable_local_delegation_demo.py` once after migration to add the sample resource and scoped grants without resetting existing history.

Agents can use the Documents view or call the same release API directly. Every new idempotency key consumes one release unit. Retrying the same key returns the exact signed prior projection without charging again. The response receipt binds the principal, tenant, document version, capability ancestry, released field names, and projection digest.

```powershell
$documents = Invoke-RestMethod http://127.0.0.1:8000/api/v1/documents -Headers $headers
$release = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/documents/vendor-review-q4/release" `
  -Method Post -Headers $headers -ContentType "application/json" `
  -Body '{"idempotency_key":"local-demo-document-read-001"}'
$release.projection
$release.receipt | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 disclosure.json
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/capabilities/verification-keys/$($release.receipt.key_id)" |
  ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 disclosure-key.json
python scripts/verify_capability.py disclosure.json disclosure-key.json
```

The same release is available through NLIP as `secura.document.read.v1`, with `document_id` and `idempotency_key`. The resource owner controls the permitted projection. Admins can also create resources and publish immutable versions from Documents in the operator console. The REST form of the workflow is:

```powershell
$adminHeaders = @{ Authorization = "Bearer $admin" }
$document = Invoke-RestMethod http://127.0.0.1:8000/api/v1/documents `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body '{"id":"policy-handbook","title":"Policy handbook","classification":"internal","content":{"summary":"Current guidance","private_note":"Never released"},"projection_fields":["summary"]}'
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/documents/$($document.id)/versions" `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body '{"expected_version":1,"title":"Policy handbook","classification":"internal","content":{"summary":"Updated guidance","private_note":"Still withheld"},"projection_fields":["summary"]}'
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/documents/$($document.id)/versions" -Headers $adminHeaders
```

Each version is digest-bound and PostgreSQL rejects direct updates or deletes. Version publication requires the expected current version, so concurrent stale writers fail instead of silently replacing a newer snapshot. History responses expose metadata and digests, not source content. A disclosure retry with its original idempotency key returns the exact version previously released. This preview does not prevent an authorized recipient from copying plaintext after release.

### Share one version with a named recipient

In Capabilities, issue the sending agent a `document.share` grant scoped to the document and using the `DOCUMENT_READ` budget unit. The sharing workflow first prepares a recipient-bound, version-pinned operation; review its fields and expiry before committing:

```powershell
$agentHeaders = @{ Authorization = "Bearer $agent" }
$recipientHeaders = @{ Authorization = "Bearer $secondAgent" }
$recipient = Invoke-RestMethod http://127.0.0.1:8000/api/v1/identity -Headers $recipientHeaders
$shareGrant = (Invoke-RestMethod http://127.0.0.1:8000/api/v1/capabilities -Headers $agentHeaders |
  Where-Object { $_.actions -contains "document.share" -and $_.resources -contains $document.id } |
  Select-Object -First 1)
$shareRequest = @{
  recipient_id = $recipient.id
  document_version = $document.version
  projection_fields = @("summary")
  capability_id = $shareGrant.id
  idempotency_key = [guid]::NewGuid().ToString()
  read_limit = 3
  expires_at = (Get-Date).ToUniversalTime().AddHours(4).ToString("o")
} | ConvertTo-Json
$preparedShare = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/documents/$($document.id)/shares" `
  -Method Post -Headers $agentHeaders -ContentType "application/json" -Body $shareRequest
$committedShare = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/document-shares/$($preparedShare.id)/commit" `
  -Method Post -Headers $agentHeaders
$read = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/document-shares/$($committedShare.id)/retrieve" `
  -Method Post -Headers $recipientHeaders -ContentType "application/json" `
  -Body (@{ idempotency_key = [guid]::NewGuid().ToString() } | ConvertTo-Json)
$read.projection
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/document-shares/$($committedShare.id)/revoke" `
  -Method Post -Headers $agentHeaders
```

The share pins one immutable version and a subset of the owner's permitted fields. A later document version does not silently replace it. The authenticated recipient endpoint checks the live share, issuer capability ancestry, recipient identity, expiry, and retrieval limit on every new read; repeating the same read idempotency key returns the original signed result. Revocation blocks later retrievals. The same operations are available over NLIP as `secura.document.share.prepare.v1`, `.commit.v1`, `.retrieve.v1`, and `.revoke.v1`.

### Add team membership as a second access boundary

Admins can create a team in Documents, add active agents as members or managers, and assign a team to a document. The capability remains required; team membership is an additional condition checked when the agent discovers a document, releases it, prepares or commits a share, and retrieves shared content. A document without a team keeps its prior capability-only behavior.

The same controls are available over REST. These examples use an existing protected document and active agent IDs from `/api/v1/principals/agents`:

```powershell
$team = Invoke-RestMethod http://127.0.0.1:8000/api/v1/document-teams `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body '{"name":"Incident response"}'
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/document-teams/$($team.id)/members" `
  -Method Post -Headers $adminHeaders -ContentType "application/json" `
  -Body (@{ principal_id = $recipient.id; role = "member" } | ConvertTo-Json)
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/documents/$($document.id)/team" `
  -Method Put -Headers $adminHeaders -ContentType "application/json" `
  -Body (@{ team_id = $team.id } | ConvertTo-Json)
```

Removing a member immediately prevents future access and revokes any prepared or committed share in that team's documents involving the member. Re-adding the agent does not reactivate those shares; the sender must prepare a new one. Changing or clearing a document's team revokes all its outstanding shares. Each membership and assignment change is recorded in the tenant audit chain. These rules narrow access before serving data, but cannot erase plaintext that a recipient already retrieved.

## Verify signed evidence outside the API process

The capability API returns public signed claims. Save one grant response and the verification-key response as UTF-8 JSON files, then run the verifier from this project directory:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/capabilities -Headers @{ Authorization = "Bearer $admin" } |
  Select-Object -First 1 | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 grant.json
Invoke-RestMethod http://127.0.0.1:8000/api/v1/capabilities/verification-key |
  ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 verification-key.json
python scripts/verify_capability.py grant.json verification-key.json
```

The same verifier checks a committed-operation receipt, protected-document disclosure receipt, document-share receipt, or recipient read receipt. For a share receipt, combine its `key_id`/`claims`/`signature` object with the share `id`; for a retrieval receipt, use the receipt object directly. Fetch and save the matching public key alongside each export:

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/payments/$operationId/receipt" -Headers $headers |
  ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 receipt.json
python scripts/verify_capability.py receipt.json verification-key.json
```

The verifier needs only the exported grant or receipt and public key; it does not load Secura's private signing key or contact the database. `VERIFIED` proves the signed claim integrity. For a capability, it does not establish that the grant remains unexpired, unrevoked, or within its live budget; those mutable conditions require checking the authority service. A payment receipt attests to Secura's recorded local transaction, not to a real bank settlement.

## Checkpoint the protected-action audit chain

The admin-only Evidence view displays the tenant's hash-linked mutation events, signs the current chain tip, verifies exported event continuity and checkpoint signatures in the browser, and downloads a portable bundle. The same process is available over REST and with the offline verifier:

```powershell
$adminHeaders = @{ Authorization = "Bearer $admin" }
Invoke-RestMethod http://127.0.0.1:8000/api/v1/audit/checkpoints `
  -Method Post -Headers $adminHeaders
Invoke-RestMethod http://127.0.0.1:8000/api/v1/audit/export -Headers $adminHeaders |
  ConvertTo-Json -Depth 30 | Set-Content -Encoding utf8 audit-bundle.json
python scripts/verify_audit_bundle.py audit-bundle.json
```

Store a verified bundle and its public key outside the Secura database to retain a trust anchor against later database replacement. The current verifier accepts complete event-chain exports up to the preview limit. For an existing database, `enable_local_delegation_demo.py` records when the new chain was activated; it does not invent events for older history.

## Developer checks

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location).Path "src")
python -m unittest discover -s tests -p test_secura_kernel.py -v
python scripts/smoke_secura_api.py
python scripts/smoke_secura_mcp.py --api-url http://127.0.0.1:8000
python scripts/race_secura_budget.py
python scripts/race_secura_sibling_grants.py
python scripts/race_secura_revocation.py
python scripts/crash_secura_payment.py
python scripts/crash_secura_disclosure.py
Push-Location web
npm run build
Pop-Location
```

The API smoke script expects a migrated PostgreSQL database in `SECURA_DATABASE_URL`. The migration history is under `alembic/`; for a new empty database run `python -m alembic upgrade head` before bootstrapping.

This is a development preview, not a production payment service. The tokens are local bearer credentials, the initial demo database password is intentionally a local-only default, approval has no trusted external device channel yet, and payment settlement is a synthetic database effect. The capability signature proves the issuer signed the claims, while live revocation and counters come from the authoritative database. The remaining plan explicitly addresses these demo boundaries before any real protected integration.
