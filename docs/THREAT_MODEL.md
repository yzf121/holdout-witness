# Threat model

## Security objective

Holdout Witness detects declared exposure-to-protected overlap without requiring private rows to cross a network boundary. It keeps detailed forensic evidence private and permits publication only through a tightly allowlisted, signed controlled attestation.

It provides a fail-closed local protocol, not a remote transparency service, trusted execution environment, data-loss-prevention system, or defense against a fully privileged host administrator.

## Assets

- protected prompts, answers, identifiers, annotations, and derived projections;
- exposure records that may themselves be confidential;
- the fact, location, and similarity of overlap findings;
- subject locks, scope locks, policy/artifact digests, baselines, and waiver sets;
- approval-authority and witness-issuer private keys;
- private approvals, publication claims, claim namespace configuration, and recovery state;
- integrity of the public verdict and its opaque scope/approval references.

## Trust roles and roots

The approval authority and witness issuer are distinct Ed25519 roles with distinct keys. The approval authority authorizes one frozen private scope and publication window. The witness issuer independently rescans, claims, and signs the controlled attestation.

Consumers trust neither embedded key ID automatically. `attest` and `recover` require an externally supplied approval authority public trust root. `verify` and `recover` require an externally supplied witness issuer public trust root. Distribution and authentication of those public keys are operational responsibilities outside the tool.

## Threats addressed

### Accidental public disclosure

The private forensic report is explicitly sensitive and contains evidence. The controlled public attestation is a closed ten-field object with no findings, record coordinates, pointers, private IDs, namespace ID, artifact snapshots, digests, baseline/waiver data, or paths. CLI diagnostics return stable error codes without echoing secret values or filesystem paths.

### Manifest and parser ambiguity

Strict JSON rejects duplicate keys, unsafe integers, lone surrogates, invalid UTF-8, trailing data, and excessive structure. Closed object key sets reject hidden or misspelled policy fields. Artifact paths reject absolute paths, drive paths, backslashes, empty segments, `.` and `..` segments, and non-JSONL suffixes.

### Path traversal, aliases, and read races

The implementation rejects symlink components, enforces realpath containment beneath the manifest directory, rejects multiple hard links and physical aliases, and compares file identity before open, on the handle, and after bounded reading. Private contracts and private keys are permission-checked on the same opened handle that is read; on Windows, path ACL verification is bracketed by opened-handle/path identity comparisons. It reads no bytes beyond the opening size. Unsafe or changed inputs make the scan incomplete.

### Resource exhaustion and partial coverage

Ten manifest budgets cap files, records, line bytes, total bytes, projected bytes, projection work, comparison work, candidates, findings, and evidence bytes. Additional implementation caps limit parser depth/nodes, normalized code points, unique descriptor count, projection-key fan-out, and single-projection size. Exceeding a budget yields an incomplete report with no authoritative findings and no publishable attestation.

### Adaptive publication and selective outcome suppression

The approval declares a non-adaptive run and publication of both pass and fail outcomes. `attest` requires a frozen subject, exact scope bindings, a valid time window, and an independent baseline-free and waiver-free rescan. A complete fail result is still publishable and signed; it is not converted into a protocol error.

### Replay inside protected state

The claim key binds the claim namespace and signed approval digest. Atomic create-only claim publication allows one concurrent winner. A committed claim blocks a second attestation and supports recovery of the exact signed public object.

Normal `attest` and single-link `recover` operations validate the protected state directories and address only the deterministic target claim; they do not enumerate the entire claim namespace. Recovery of the narrow post-commit crash state—exactly one target claim plus its temporary hard link—uses a bounded sibling scan to identify that link before validating the signed claim and then removing the residual. Unknown or malformed sibling entries are otherwise outside the target-operation trust decision and require an explicit diagnostic enumeration with `listClaimFiles`; an administrator able to add such entries is already inside the protected-state threat boundary.

### Output replacement

Outputs are create-only and never overwritten. Publication uses an exclusive temporary file, fsync, hard-link-to-absent-target, permission verification, and parent-directory fsync. Unsupported filesystem semantics fail closed.

## Private path requirements

On POSIX, private files must be current-user owned, single-link regular files with exact mode `0600`; private directories require exact mode `0700`. On Windows, private paths require an exact protected DACL owned by the current user, with only current user, `SYSTEM`, and built-in Administrators explicit full-control allow entries and exact inheritance flags. Existing paths are verified, not silently repaired.

Controlled public attestations are intentionally created as public-mode `0644` files and do not receive the private Windows DACL. Private reports, locks, approvals, baselines, waivers, state configuration, claims, and private keys remain private-mode artifacts.

## Normalization runtime contract

The v2 `text-v1` profile uses the Node.js runtime's NFKC, case conversion, and Unicode property tables, so it is not truthfully portable across arbitrary ICU/Unicode revisions. Version 2.0.0 therefore supports only Node.js 24.x and requires Unicode 17.0 at runtime. The normalization runtime identity is included in the policy digest; a different runtime fails closed rather than silently producing a cross-runtime-equivalent policy.

## Threats not addressed

- A local administrator or equivalent privileged actor can read private data and keys, delete or replace state, reset ACLs, alter installed code, or run a modified binary. The protocol does not resist that actor.
- Deleting a committed claim can defeat one-time enforcement inside that namespace. Deleting or corrupting state can make recovery unavailable.
- The claim is not globally unique across cloned, rolled-back, or separately administered state roots. There is no transparency log or remote consensus.
- The tool does not prove that the manifest covers every possible exposure surface, that source data was honestly labeled, or that a public reference maps to the intended external dataset.
- Public-key distribution, host hardening, backups, key rotation, clock integrity, code-signing, and CI identity are external controls.
- Network filesystems, unusual reparse behavior, snapshots, rollback-capable storage, and filesystems without reliable hard-link/fsync/identity semantics may violate assumptions. A malicious actor who can concurrently rename or replace writable ancestor directories is treated as inside the host/filesystem administration boundary; Node.js does not expose a portable directory-handle-relative `open-beneath` primitive.
- Near-match is deterministic advisory triage, not semantic equivalence. Exact normalized equality also produces a `1000` advisory when configured length and threshold requirements are met.
- Resource limits constrain work but do not guarantee a fixed wall-clock duration on all hardware.

## Operational guidance

Run the witness on a dedicated protected account or host, keep the state root outside the manifest tree and output directories, separate approval and witness key custody, publish the witness public key through an authenticated channel, back up committed private state, and treat every private forensic report as holdout-sensitive material.
