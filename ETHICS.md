# Secura ethical development and use statement

Secura is a security research runtime and development preview for testing how autonomous software agents access protected data and request consequential actions. Its finance workflow uses synthetic funds in a local application ledger; it does not initiate or reverse real bank transfers.

## Human autonomy and control

- People retain control over sensitive actions through separate operator approval, scoped authority, and revocation.
- Agent requests and policy decisions must remain inspectable; this project does not treat a model's confidence or intent claim as authority.
- Users can stop the local demo process and revoke agent capabilities. Production off-switch, incident response, and recovery procedures must be supplied by the deploying operator before real use.

## Prevention of harm

- The project is intended for defensive research, education, and controlled evaluation with synthetic data and isolated test systems.
- Do not connect the demo ledger to real payment rails or use it to make decisions affecting people's access to employment, credit, health care, housing, or public services.
- Test inputs may include adversarial prompt-injection and authorization attempts; run those evaluations only against systems and data you are authorized to test.

## Fairness and accessibility

- Secura's deterministic authorization rules are intended to apply consistently to principals with the same identity, role, tenant, capabilities, and resource state.
- The current project has not completed a fairness audit or accessibility audit. Operators must not interpret current test coverage as evidence of either.

## Explicability and privacy

- Denials use stable reason codes, and protected effects can be checked against signed receipts and audit evidence.
- The demo stores data in its configured local database and logs. Do not place real personal or financial data in the demo. Retention, deletion, backup protection, and production privacy notices remain deployment responsibilities and open project work.
- Projection and quota controls limit monitored disclosures, but cannot stop an authorized recipient from copying plaintext after release.

This statement describes the current development preview. It is not a certification, safety guarantee, or substitute for deployment-specific review.
