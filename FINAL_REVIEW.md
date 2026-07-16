# Final Review

## Status

Pending final clean-snapshot review.

## Version reviewed

2.0.0

## Release candidate summary

Holdout Witness is an offline TypeScript CLI and library for scanning declared exposure artifacts against protected holdout data, retaining evidence in private reports, and publishing narrowly controlled Ed25519 attestations.

## Current local evidence

- `npm run validate`: pass.
- Tests: 43 passed and 2 POSIX-only tests skipped on Windows.
- Documentation contract: pass.
- Schema contract: pass.
- Workflow contract: pass.
- Fresh-installed package contract: pass.
- VS Code diagnostics: no errors.

## Security boundary

- No runtime dependencies, network client, telemetry, plugin loading, or repository-content execution.
- Strict JSON, canonical JSON, canonical Base64, and runtime-pinned text normalization.
- Separate approval and witness trust roots with role-specific signed payloads.
- Private evidence is not copied into the controlled public attestation.
- Private files and directories require protected POSIX modes or exact protected Windows DACLs.
- Claim publication is create-only and crash recovery validates authenticity before cleanup.
- Resource and namespace enumeration budgets fail closed.

## Remaining release gate

The candidate must be committed into an independent Git repository and validated from a clean clone/fresh export. After that snapshot exists, all final reviewers must confirm P0=0, P1=0, and Final Gatekeeper=Ship. This file must then be updated from Pending to Ship before tagging or creating a GitHub Release.
