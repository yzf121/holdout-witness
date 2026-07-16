# Subagent Acceptance

## Review chain

This record applies only to the exact release snapshot that passes the hard gates below.

## Findings closed before final review

- Windows PowerShell invocation now uses a fixed script and environment variables with `shell: false`.
- Text normalization fails closed outside Node.js 24 / Unicode 17 and the runtime profile is policy-bound.
- Private artifacts are validated and read through the same opened handle.
- Public attestations use public permissions rather than private-file permissions.
- Claim publication treats successful absent-target hardlink creation as the commit point.
- Crash residual links are removed only after claim parsing, signature verification, binding checks, state checks, and publication-window checks.
- Ordinary target claim recovery avoids namespace enumeration; crash-residual recovery uses a bounded sibling scan.
- All JSON schemas identify their corresponding runtime parser as authoritative for exact keys and semantic invariants.
- Documentation distinguishes private/data hardlink rejection from public-file identity checks.
- The npm lifecycle validates the real tarball in a fresh consumer and checks runtime API, CLI, TypeScript declarations, protocol lifecycle, recovery, and package allowlist.

## Current hard gates

- `npm run validate`
- `npm audit`
- normal `npm pack`
- `git diff --check`
- clean-clone/fresh-export validation on the exact committed snapshot
- Ubuntu and Windows GitHub Actions on Node.js 24

## Acceptance condition

Final acceptance requires independent Architecture, Security, QA/Release, Documentation/Growth, and Final Gatekeeper reviews with P0=0, P1=0, and a final decision of Ship. Any code, schema, workflow, security-boundary, or public-contract change invalidates acceptance until validation and review are repeated.

## Final acceptance

Accepted for version 2.0.0 at P0=0 and P1=0. The exact committed snapshot passed 45 tests with 2 POSIX-only skips on Windows, all scripted contracts, zero-vulnerability audit, clean rebuild comparison, and packed-package consumer validation. Final Gatekeeper decision: Ship.
