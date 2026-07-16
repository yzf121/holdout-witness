# Iteration Log

## Iteration 01 — Problem and prior-art research

Selected private holdout exposure as the project boundary after comparing data-quality, secret-scanning, experiment-tracking, provenance, and dataset-deduplication tools. The product claim was narrowed to offline evidence and controlled publication, not a universal non-contamination proof.

## Iteration 02 — Protocol v2 rebuild

Rebuilt the project around strict JSON, deterministic canonicalization, frozen subjects, scope locks, signed approvals, protected state, private forensic reports, publication claims, and ten-field controlled public attestations.

## Iteration 03 — Independent trust roots

Separated approval authority and witness issuer Ed25519 keys, added role-specific domain separation, rejected key reuse, and bound approval, claim, and attestation signatures to distinct payloads.

## Iteration 04 — Determinism and bounded analysis

Pinned `text-v1` normalization to Node.js 24 and Unicode 17, bound runtime identity into the policy digest, and added hard limits for files, records, lines, bytes, projections, comparisons, candidates, findings, and evidence.

## Iteration 05 — Secure local I/O

Added strict containment, symlink and physical-alias rejection, opened-handle identity checks, POSIX private modes, exact protected Windows DACLs, public-output permissions, create-only publication, fsync, and hardlink-based absent-target commits.

## Iteration 06 — Crash recovery and replay safety

Added deterministic claim keys, claim-first publication, idempotent recovery without the witness private key, concurrent claimant tests, and verified cleanup of the narrow post-commit temporary-hardlink crash state.

## Iteration 07 — Adversarial review fixes

Fixed Windows PowerShell path injection, normalization-runtime ambiguity, private-file TOCTOU, public permissions, commit-point rollback behavior, premature residual cleanup, and ordinary recover namespace enumeration.

## Iteration 08 — Release engineering

Added a full `prepack` validation gate, real tarball fresh-install checks, TypeScript consumer checks, npm metadata, SHA-pinned Ubuntu/Windows CI, full dependency audit, clean examples, npm/npx onboarding, and an expanded prior-art matrix.

## Iteration 09 — Final architecture findings

Bound crash-residual sibling enumeration to a platform-aware entry budget, added the combined residual-plus-oversized-namespace regression test, clarified schema/runtime authority for all ten schemas, and narrowed hardlink claims in public documentation to actual implementation behavior.

## Current validation evidence

- `npm run validate`: pass.
- Tests: 45 passed, 2 POSIX-only tests skipped on Windows.
- Documentation, schema, workflow, and packed-package contracts: pass.
- VS Code diagnostics: no errors.
- Independent clean Git snapshot, rebuild comparison, package consumer checks, and final Ship reviews are complete. Remaining work is GitHub push, hosted CI, tag, and release creation.
