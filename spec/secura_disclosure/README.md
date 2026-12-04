# Secura document disclosure model

This bounded TLA+ model follows the named-recipient share path in `src/secura/documents.py` and `src/secura/document_teams.py`. It starts with a prepared share of immutable document version 1, a one-read limit, one active read grant, and two possible idempotency keys. It interleaves share commit with version publication, exact-version reads with quota contention, share/grant revocation, team-membership removal, principal deactivation, expiry, pinned-version tampering, response loss, process crash/restart, and retries.

## Run

Use Java 11 or later and the pinned TLA+ Tools v1.7.4 jar described in [the payment model instructions](../secura_payment/README.md). From the repository root:

```powershell
$env:TLA2TOOLS_JAR = 'C:\path\to\tla2tools.jar'
python scripts/run_secura_model_check.py --model document-disclosure
```

The shared runner verifies the release jar's SHA-1 and SHA-256 and writes TLC state data to `.runtime/tlc/document-disclosure/`.

On Windows 11 with Java 17, TLC explored **61,683 generated states** (**8,636 distinct**) to depth 15 with four workers and found no invariant or temporal-property violations.

## Checked properties

- Share commit creates the share receipt, commit audit event, and one share-capability charge together, only for the current head version.
- The per-share read limit is conserved across two competing idempotency keys.
- Each successful disclosure creates one read record, one signed-receipt placeholder, and one audit placeholder atomically.
- Reads expose only the named public field from the exact pinned version; the restricted field never appears in any read projection.
- Each recorded release had an active share, team, both team memberships, grant, principals, and unexpired authority at its serialization point.
- A denied commit/read/retry does not change protected share, quota, disclosure, receipt, or audit state.
- A same-key retry after a lost response replays the saved version/projection without spending another read or creating more evidence, while current authorization is checked again first.
- Membership removal revokes a prepared or committed share. A read ordered before removal is a completed prior disclosure; later reads are denied. Publication of version 2 does not retarget a committed share from version 1.

## Scope and assumptions

The model abstracts row locks and the enclosing PostgreSQL transaction as atomic actions. It represents one tenant, one share, one sharer, one recipient, one team, one capability, two idempotency keys, one permitted field, one restricted field, two document versions, and a one-read limit. The underlying service supports larger read limits and arbitrary bounded projections. The model does not prove SQLAlchemy, PostgreSQL locking/isolation, receipt cryptography, HTTP/NLIP parsing, arbitrary JSON projection safety, or host/database integrity. Tampering is modeled as an external mutation and must be denied by the digest check; database trigger enforcement itself is not proved here. A previously returned plaintext cannot be recalled after access is revoked.

This finite-state safety check is complementary to the real PostgreSQL share/membership race, read-limit race, exact-version smoke, and process-crash recovery scripts; it does not replace them or prove the implementation.
