# Technical design

## v2 architecture

Holdout Witness is a zero-runtime-dependency TypeScript ESM package built on Node.js primitives. The implementation is split into strict JSON and canonical encoding, closed contract parsing, secure local I/O, detector execution, domain-separated cryptography, publication protocol, and a value-free CLI boundary.

The principal v2 artifacts are:

1. **Manifest**: the closed detector policy and resource budget.
2. **Subject lock**: a private snapshot of exposure artifacts plus a caller-chosen subject identifier.
3. **Scope lock**: a private binding of policy, subject, exposure snapshots, and protected snapshots.
4. **Approval**: a private, time-bounded Ed25519 approval-authority signature over the scope and publication controls.
5. **Private forensic report**: the only scan output containing evidence and finding coordinates.
6. **Controlled public attestation**: a ten-field public allowlist signed by the witness issuer.
7. **Publication claim**: a private, signed state record that binds the approval, private scope, public attestation, witness identity, and claim namespace.

The private forensic report and controlled public attestation are intentionally different contracts. No projection evidence or private digest is transformed into the public object.

## Strict JSON and canonical JSON

Contract files and JSONL records use a custom strict parser. It rejects duplicate keys, trailing data, invalid escapes, unescaped controls, lone UTF-16 surrogates, non-finite numbers, unsafe integer literals, excess depth, excess parser nodes, and invalid UTF-8. JSONL lines must be non-empty objects.

Canonical JSON is used for digests, signatures, equality keys, evidence byte accounting, and conflict checks:

- object keys are ordered by raw UTF-16 code units through `charCodeAt`, not locale collation and not Unicode code-point order;
- arrays retain source order;
- strings reject lone surrogates and use JSON escaping;
- numbers must be finite, and integer values must be safe integers.

A domain digest is SHA-256 over the UTF-8 bytes of canonical JSON `[domain, payload]`. A signature signs the same canonical byte construction with Ed25519.

## Digest and signature domains

The protocol uses these exact v2 domains:

| Purpose | Domain |
| --- | --- |
| Manifest policy digest | `holdout-witness/policy/v2` |
| Frozen subject digest | `holdout-witness/subject-lock/v2` |
| Protected artifact digest | `holdout-witness/protected-artifacts/v2` |
| Scope-lock digest | `holdout-witness/scope-lock/v2` |
| Signed approval digest | `holdout-witness/signed-approval/v2` |
| Controlled attestation digest | `holdout-witness/controlled-attestation/v2` |
| Claim key | `holdout-witness/claim-key/v2` |
| Private finding fingerprint | `holdout-witness/private-finding/v2` |
| Approval signature | `holdout-witness/approval-signature/v2` |
| Attestation signature | `holdout-witness/attestation-signature/v2` |
| Publication-claim signature | `holdout-witness/claim-signature/v2` |

Signatures are canonical 64-byte Ed25519 signatures encoded as 88-character base64. Key IDs are `hwk1-` plus SHA-256 of the SPKI DER public key. Approval and witness roles require separate keys.

## Artifact bindings

The policy digest commits to the complete parsed manifest. Artifact snapshots contain artifact ID, raw-file SHA-256 digest, opening byte length, and parsed record count, sorted by artifact ID using UTF-16 code-unit ordering.

The subject digest commits to the caller-provided subject ID and exposure snapshots. The protected digest commits to protected snapshots. The scope-lock digest commits to subject ID, policy digest, subject digest, protected digest, exposure snapshots, and protected snapshots.

An approval commits to the subject and scope digests, claim namespace, opaque public scope and approval references, approval window, `nonAdaptiveDeclared: true`, and `publishBothOutcomes: true`. `attest` verifies the signature against a caller-supplied approval authority public key and requires exact approval/subject/scope/state bindings.

The private publication claim commits to the approval digest, all private scope bindings, witness key ID, controlled attestation digest, and the complete attestation. The controlled public attestation intentionally exposes only its ten-field allowlist.

## Secure reads and aliases

Artifact paths are explicit forward-slash relative JSONL paths. The manifest directory is resolved once; every artifact must resolve beneath it. Symlink components, non-regular files, path aliases, physical aliases, multiple hard links, and exposure/protected physical aliasing are rejected. Reads compare device/inode, size, timestamps, and link count before open, on the open handle, and after reading. The reader never consumes bytes beyond the opening file size.

Private inputs require exact protection. POSIX files are current-user owned, single-link, and exactly `0600`; private directories are exactly `0700`. Windows paths require a protected exact DACL owned by the current user, with only current user, `SYSTEM`, and built-in Administrators full-control allow entries and exact file/directory inheritance flags.

## Atomic create-only output

All JSON, key, lock, report, state, claim, and attestation outputs are create-only. The writer:

1. rejects an existing target and symlinked path components;
2. creates a unique temporary file with exclusive creation;
3. applies and verifies private permissions when required;
4. writes and fsyncs the temporary file;
5. hard-links the temporary inode to the absent target as the atomic publication step;
6. removes the temporary name, verifies the final private path, and fsyncs the parent directory.

If the filesystem cannot provide this hard-link create-only primitive, the operation fails with `atomic-create-only-unsupported`. Existing outputs are never overwritten. Attestation publication is the sole idempotent exception: if the target already contains the same valid attestation, it is accepted; a different valid object is a conflict.

## Projection and detector semantics

Projection descriptors are deduplicated by semantic definition per artifact, then shared across checks. The implementation caps unique semantic descriptors at 256 per artifact, total projection check keys at 256 per artifact, and one projection at 4 MiB.

`text-v1` is exactly:

1. Unicode NFKC;
2. JavaScript `toLowerCase()`;
3. replace every run outside Unicode letters and numbers with one ASCII space;
4. trim;
5. collapse whitespace runs to one space.

It does not use locale-sensitive lowercasing.

- **Exact projection** compares canonical JSON of complete ordered projections and preserves JSON type.
- **Normalized overlap** applies `text-v1` to required strings and compares complete ordered projections.
- **Typed ID overlap** requires the configured exact string or safe-integer type and performs no coercion.
- **Answer leakage** accepts string, number, or boolean scalars, converts with `String`, applies `text-v1`, and checks whether the protected normalized target occurs in the exposure normalized field.
- **Near match** applies `text-v1`, forms multiset adjacent bigrams over Unicode code points, and computes `floor(2000 * intersection / (leftCodePoints + rightCodePoints - 2))`. Minimum normalized length is also counted in code points. Exact normalized equality is evaluated normally and yields `1000`; if it meets the configured length and threshold, it produces an advisory finding. Near-match findings are always approximate and never block by themselves.

Missing pointers, wrong types, empty protected comparable text, normalized values above 16,384 code points, or projection budget exhaustion make the complete scan incomplete.

## Analysis, baselines, and waivers

For every edge and check, the analyzer evaluates the full Cartesian product of exposure and protected records. If edge sides have sizes $E$ and $P$, the check has $E \times P$ candidates. Total candidates are:

$$
C = \sum_{e \in edges}\sum_{c \in checks(e)} |exposure(e)|\,|protected(e)|
$$

Comparison work is conservatively charged from canonical projection byte lengths multiplied across the opposite side. The implementation does not build value indexes or emit public value hashes.

Private finding fingerprints bind the private scope, rule/check/edge identifiers, artifact coordinates, pointers, evidence projections, and similarity. Baselines contain sorted fingerprints and apply only to an exactly matching scope. Waivers are private, exact-fingerprint, scope-bound, owner/reason/ticket attributed, and valid only when their full timestamp window covers the scan.

Baselines and waivers affect private triage but do not change detector evidence. Public attestation always performs an independent rescan without either mechanism.

## Completion and resource budgets

The manifest requires `maxFiles`, `maxRecordsPerFile`, `maxLineBytes`, `maxTotalBytes`, `maxProjectedBytes`, `maxProjectionWorkBytes`, `maxComparisonWorkBytes`, `maxCandidates`, `maxFindings`, and `maxEvidenceBytes`. Parser input limits separately cap manifests, locks, baselines, waivers, approvals, reports, attestations, state configuration, claims, and PEM files.

An incomplete condition has priority over findings. The final private report has `completion: incomplete`, `outcome: incomplete`, exit code `3`, zero evaluated candidates, zero authoritative findings, zero finding-derived baseline/waiver counts, and `attestationEligible: false`. Complete reports use exit `0` for no unwaived blocking findings and `1` otherwise.

## Publication transaction and incomplete semantics

`attest` verifies all private contracts and trust roots, independently rescans the approved scope, constructs and signs the public attestation, constructs and signs the private claim, then creates the claim before publishing the requested public output.

This order produces two important transaction states:

- **Claim absent**: no successful local publication claim has been committed for that approval in this namespace.
- **Claim present, requested output absent**: the claim was atomically committed but the final public file was not written, for example because of a crash or output failure. This is an incomplete publication transaction, not permission to attest again.

Once a claim exists, a second `attest` fails as already claimed. `recover` is the supported completion path. It does not rescan and does not require the witness private key. It verifies the caller-supplied approval authority trust root, caller-supplied witness public trust root, state configuration, approval bindings, claim filename/key, claim and attestation signatures, attestation digest, witness identity, and approval publication window, then idempotently writes the exact stored attestation.

A legal live temporary claim file is ignored during state listing because it is not a committed claim. Foreign filenames or malformed claim entries fail closed.

## One-time claim boundary

The claim key is a digest of claim namespace ID and signed approval digest. Atomic create-only publication ensures one concurrent winner inside an intact protected namespace. This is not a global transparency guarantee. A local administrator who can delete or replace the state root, config, claims, or keys can defeat availability or local replay prevention. Network filesystems and filesystems without required atomic and identity semantics are outside the intended boundary.

## Public verification

`verify` strictly parses the controlled attestation, derives the expected key ID from the caller-provided witness public key, and verifies the Ed25519 signature over the unsigned nine-field payload. A valid `pass` object returns `0`; a valid `fail` object returns `1`; malformed objects, wrong trust roots, and invalid signatures return `2`.
