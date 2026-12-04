# Source and contribution provenance

## Upstream source

Secura is based on the SecureClaw research runtime by Yuhan Ma and Stefan Schmid. The upstream project and its MIT notice are at [ponyyuhan/SecureClaw](https://github.com/ponyyuhan/SecureClaw). The root `LICENSE` preserves the upstream copyright and MIT terms. Keep the research citation in [CITATION.cff](../CITATION.cff) and the attribution in [README.md](../README.md) when redistributing this derivative.

## Secura work recorded in this checkout

The README identifies Shobit Kapoor as the Secura project contributor. The current project adds a protected-resource transaction application, PostgreSQL persistence and migrations, the React operator and agent consoles, Secura API/NLIP/MCP clients, capability and approval controls, signed evidence, document versioning and sharing, Compose deployment, recovery controls, and their implementation records. The master plan and [release notes](release_notes.md) describe verified implementation slices and boundaries.

For a reviewable source map, [provenance_snapshot_20261204.json](provenance_snapshot_20261204.json) compares this directory's retained files with SecureClaw commit `7898482e388eb9320e9b8aa79d4139fa30f314fe` (dated September 27, 2026). After normalizing text line endings, 213 of 219 upstream-tracked files are identical, 6 are modified, none are absent from the current tree, and 152 files are current-only. The snapshot lists each path. Content classification shows where files differ; it does not establish who authored a change or when it was made.

## History limitation

This workspace arrived without `.git` metadata, branch name, Secura commit IDs, or an upstream merge base. A new public `main` history was initialized at commit `3b7c5ffd4b72fa52a2abb049354d17dc78236a2f`; it records the publication snapshot, not the missing development history. The content comparison supplies a file-by-file baseline, but cannot reconstruct Secura's earlier commits, establish change authorship, or prove this directory descended from the upstream commit. Preserve this limitation when citing the new repository and record the public commit, clean-tree status, source fingerprint, and artifact digests together.

## Third-party material

Preserve each bundled adapter, benchmark, model, and frontend dependency notice at its source. The source repository's third-party inventory and local notices remain applicable; this root MIT notice does not replace them.
