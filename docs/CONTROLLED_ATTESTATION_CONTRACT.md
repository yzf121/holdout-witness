# Controlled public attestation contract

The v2 controlled public attestation is the only public protocol artifact produced by `attest`. It is deliberately separate from the sensitive private forensic report.

## Exact top-level allowlist

The object has exactly these ten top-level fields and no others:

1. `kind` — constant `holdout-witness-controlled-attestation`.
2. `schemaVersion` — constant `2.0.0`.
3. `tool` — exactly `{ "name": "Holdout Witness", "version": "2.0.0" }`.
4. `publishedAt` — canonical UTC timestamp with milliseconds.
5. `publicScopeRef` — random opaque public reference copied from the approved scope.
6. `publicApprovalRef` — random opaque public reference copied from the approval.
7. `verdict` — `pass` or `fail`.
8. `controls` — exactly five true booleans: `independentRescan`, `baselineFree`, `waiverFree`, `privateEvidence`, and `namespaceClaimed`.
9. `issuer` — exactly the witness `keyId`, role `witness-issuer`, and algorithm `Ed25519`.
10. `signature` — canonical base64 Ed25519 signature.

The order used when the implementation writes JSON is stable, but validation is by exact key set and value contract rather than textual property order.

The public file is created with mode `0644` on POSIX. On Windows it follows the containing directory's ordinary inheritance policy and is not hardened with the exact private DACL used for private contracts and keys.

## Information deliberately excluded

The public object contains no private forensic findings or evidence. In particular, it excludes:

- raw, normalized, canonicalized, or projected field values;
- similarity excerpts or scores;
- finding fingerprints, rules, check IDs, edge IDs, artifact IDs, JSON Pointers, and record ordinals;
- subject ID and claim namespace ID;
- policy, subject, protected, scope-lock, approval, claim, artifact, attestation, or field-value digests;
- artifact sizes, record counts, coverage counts, resource accounting, and incomplete reasons;
- baseline status, waiver status, waiver attribution, and private approval fields;
- manifest paths, relative artifact paths, absolute paths, hostnames, usernames, and state paths;
- the approval-authority identity or signature.

Opaque public references are caller-visible correlation handles generated during approval. They are not private digests and must not be treated as proof without the surrounding operational publication record.

## Signature contract

The signature domain is `holdout-witness/attestation-signature/v2`. The signed payload is the complete attestation without `signature`. Signing bytes are UTF-8 canonical JSON of `[domain, payload]`, with object keys ordered by UTF-16 code units. The signature is Ed25519 and must be canonical 88-character base64 for exactly 64 bytes.

The embedded issuer key ID is SHA-256 of the witness public SPKI DER with prefix `hwk1-`. It identifies the expected key but is not a trust root.

## Verification requirements

A verifier must obtain the intended witness issuer public key through an authenticated external channel and invoke:

```sh
holdout-witness verify --attestation controlled-attestation.json --witness-public-key witness-public.pem
```

Verification requires all of the following:

- strict JSON parsing and the exact ten-field allowlist;
- all constants, timestamps, opaque-reference constraints, control booleans, roles, algorithm, key ID, and signature encoding are valid;
- the caller-provided PEM is an Ed25519 public key, not a private PEM;
- the derived public-key ID equals `issuer.keyId`;
- the signature verifies in the v2 attestation domain.

A valid `pass` attestation exits `0`. A valid `fail` attestation exits `1`. A malformed object, wrong trust root, key-ID mismatch, or invalid signature exits `2`.

Signature verification proves that the holder of the corresponding witness private key signed this exact allowlisted object. It does not independently prove that the host, state, approval authority, manifest, or private data were trustworthy.

## Creation boundary

`attest` accepts a caller-supplied approval authority public trust root, verifies the private authority-signed approval and exact subject/scope/state bindings, and performs a complete independent rescan. The attestation can be created only when the scan is frozen, baseline-free, waiver-free, complete, and bound to the supplied scope lock. Both pass and fail are publishable outcomes.

The v2 policy digest also binds the supported normalization runtime: Node.js 24.x with Unicode 17.0. This is necessary because `text-v1` uses runtime Unicode normalization and property tables.

The public signature does not include the private approval directly. The signed private publication claim binds the approval digest, private scope digests, public references, witness key ID, attestation digest, and complete attestation inside protected state.

## One-time claim boundary

`namespaceClaimed: true` means the witness committed a create-only private claim for the approval digest inside the configured protected state namespace before publishing the requested output. It does not mean a global or remotely witnessed claim exists.

The guarantee depends on the integrity and persistence of that namespace. An administrator who can delete, replace, clone, or roll back state can defeat local replay prevention. Separate state roots can each accept a claim. The public attestation alone cannot detect such rollback or cloning.

## Recovery boundary

The claim is committed before the requested public file. A crash can therefore leave a valid claim with a missing public output. A second `attest` is rejected; `recover` is the completion mechanism.

`recover` requires the private subject lock, scope lock, approval, protected state root, caller-provided approval authority public trust root, and caller-provided witness public trust root. It verifies both trust roots, all private bindings, claim filename and key, claim and attestation signatures, witness identity, attestation digest, and approval publication window. It then create-only writes the exact attestation stored in the claim. Recovery does not rescan and does not require the witness private key.

Recovery cannot reconstruct a deleted claim or state root and cannot repair a compromised namespace.