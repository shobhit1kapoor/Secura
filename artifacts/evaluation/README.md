# Signed core evaluation

This directory includes the raw report from the December 4, 2026 core evaluation, its detached Ed25519 signature, and the matching 32-byte public key. The report was generated after the evaluator began redacting bearer credentials, token fields, idempotency keys, AWS-style access IDs, and JWTs in captured stdout/stderr. It passed a secret scan; four exact scanner fingerprints are allowlisted because they are 64-character SHA-256 source-manifest entries, each verified against the report's own source manifest.

Verify the report from the repository root:

```powershell
python scripts/verify_secura_evaluation.py `
  artifacts/evaluation/secura-core-20261204T201121.502871+0000-e4b4b633.json `
  --trusted-key artifacts/evaluation/5353affa3ada7374c1a5ea6487d0f99f.pub
```

The verifier checks the report bytes, metadata, key ID, and signature without the private signing key or database. The public key is safe to publish. For independent trust, compare its ID with a value distributed separately; a public key stored beside a report is not an independent trust anchor. The run is deterministic local evidence, not a population estimate, competitor comparison, live-model result, or production-readiness claim. See `summary.json` for the key aggregate results.
