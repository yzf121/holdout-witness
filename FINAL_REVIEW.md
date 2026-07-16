# Final Review

## Status

Ship

## Version reviewed

2.0.0

## Release candidate summary

Holdout Witness is an offline TypeScript CLI and library for scanning declared exposure artifacts against protected holdout data, retaining evidence in private reports, and publishing narrowly controlled Ed25519 attestations.

## Current local evidence

- `npm run validate`: pass.
- Tests: 45 passed and 2 POSIX-only tests skipped on Windows.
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

## Final reviewer decisions

- Architecture/correctness: P0=0, P1=0 after projection-key fan-out, Windows system executable resolution, Node 24 Actions runtime, and explicit ancestor-directory threat-boundary fixes.
- Security/privacy: no unresolved release blocker; npm audit reports zero vulnerabilities and the package excludes private reports, source, tests, scripts, state, and private keys.
- QA/release/docs: Ship. Clean Git snapshot, rebuilt `dist`, tarball consumer, CLI, API, declarations, workflows, schemas, and docs are consistent.
- Final Gatekeeper: Ship.

## Final decision

P0=0, P1=0. Ship version 2.0.0.
