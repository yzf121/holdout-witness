# Changelog

All notable changes are documented here.

## 2.0.0 - 2026-07-16

### Changed

- Separated sensitive private forensic reports from the ten-field controlled public attestation.
- Added approval-authority and witness-issuer Ed25519 trust roots, frozen subject/scope bindings, protected claim state, and recovery.
- Strengthened strict JSON, canonical signing, resource accounting, create-only output, POSIX mode, and Windows DACL contracts.
- Replaced the v1 CLI surface with `keygen`, `freeze`, `scope`, `approve`, `state init`, `scan`, `baseline create`, `attest`, `verify`, and `recover`.

## 0.1.0 - 2026-07-15

### Added

- Offline Node.js 24.x / Unicode 17.0 TypeScript ESM CLI and library.
- Strict manifest, baseline, waiver, and historical v1 output contracts.
- Exact projection, normalized text-v1, typed ID, answer leakage, and approximate near-match checks.
- Deterministic historical v1 public output, finding IDs, baselines, expiring single-finding waivers, resource budgets, and secure local file handling.
- Tests, examples, schemas, CI, and package smoke validation.
