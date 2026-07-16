# Holdout Witness

Holdout Witness is an offline Node.js CLI for detecting exposure of private evaluation holdouts in explicitly declared JSONL artifacts. It is designed for local workstations and private CI where uploading holdout rows to another service would create a new disclosure boundary.

The v2 contract separates two outputs that must not be confused:

- A **private forensic report** contains finding coordinates, projected evidence, similarity scores, digests, subject metadata, resource accounting, baseline state, and waiver state. It is sensitive and stays inside the private environment.
- A **controlled public attestation** contains only a closed ten-field allowlist and an Ed25519 witness signature. It does not contain findings, evidence, private identifiers, artifact or policy digests, record ordinals, JSON Pointers, baseline data, waiver data, or filesystem paths.

The source repository contains a deliberately private forensic example under `reports/`; it is excluded from the npm package because it contains projected evidence. The npm package includes both synthetic demo input sets under `examples/`: `clean` returns a complete pass, while `basic` deliberately contains blocking overlap. It also includes schemas, public documentation, and the public verification key. The source repository's public attestation example can be verified with `examples/basic/witness-public.pem`.

Holdout Witness has zero network access, zero telemetry, and zero runtime dependencies. It uses Node.js built-ins only.

## Problem and security model

A holdout stops measuring generalization when its prompts, identifiers, targets, or close variants enter training exports, prompt corpora, retrieval stores, caches, or other exposure surfaces. Holdout Witness evaluates only the directed `exposure -> protected` comparisons declared in a strict manifest. It is not a discovery crawler and does not claim that undeclared artifacts are clean.

Publication uses two distinct Ed25519 trust roots:

1. The **approval authority** signs a private approval binding the frozen exposure subject, manifest policy, protected scope, claim namespace, public references, and publication window.
2. The **witness issuer** performs an independent baseline-free and waiver-free rescan, creates the one-time private publication claim, and signs the controlled public attestation.

The two roles must not reuse the same key. An attestation verifier must be given the intended witness issuer public key as an external trust root; a self-declared `issuer.keyId` is not trust by itself. Approval verification during `attest` and `recover` likewise requires the caller-supplied approval authority public key.

The one-time claim is only meaningful inside a protected state namespace. The administrator threat boundary is explicit: the tool cannot protect against a local administrator who can read, delete, replace, or permission-reset state files or private keys. Deleting a claim can defeat local replay prevention, and deleting state can prevent recovery. Use OS access controls, backups, separation of duties, and an appropriately protected host.

## Requirements

- Node.js 24.x with Unicode 17.0
- UTF-8 strict JSON and JSONL
- Ordinary local files; symlink components and multiple-hardlink private/data inputs are rejected. Public manifest, public key, and public attestation reads still receive identity/TOCTOU checks but are not required to be single-link.
- Manifest artifact paths below the real manifest directory
- Private files and state protected as described below

## 60-second private scan

Holdout Witness is published as a package with no runtime dependencies. Node.js 24.x is required. This creates a local demo from the examples shipped inside the package:

```sh
npm install --save-dev holdout-witness@2.0.0
node -e "require('node:fs').mkdirSync('private',{recursive:true});require('node:fs').cpSync('node_modules/holdout-witness/examples/clean','holdout-witness-demo',{recursive:true})"
npx holdout-witness scan --manifest holdout-witness-demo/holdout-witness.json --private-report private/clean-report.json
```

The command returns `0` for a complete pass, `1` for a complete blocking finding, `2` for a contract/protocol error, and `3` when coverage is incomplete. Evidence is written only to the create-only private report path.

To see a blocking result, copy the shipped `examples/basic` directory instead:

```sh
node -e "require('node:fs').cpSync('node_modules/holdout-witness/examples/basic','holdout-witness-leaky-demo',{recursive:true})"
npx holdout-witness scan --manifest holdout-witness-leaky-demo/holdout-witness.json --private-report private/leaky-report.json
```

## Install and build from source

```sh
npm ci --ignore-scripts
npm run build
node dist/cli.js --version
```

The `examples/basic` repository example deliberately demonstrates blocking overlap, so `scan`, `attest`, and `verify` return exit code `1` while still producing valid complete artifacts. The `examples/clean` example returns `0`.

## GitHub Actions

Keep protected rows in a private runner workspace or reconstruct them from repository/environment secrets. Do not upload the private report as a public artifact.

```yaml
name: holdout-witness
on: [pull_request]
jobs:
	holdout-exposure:
		runs-on: ubuntu-latest
		steps:
			- uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
			- uses: actions/setup-node@820762786026740c76f36085b0efc47a31fe5020 # v7.0.0
				with:
					node-version: 24
					cache: npm
			- run: npm ci --ignore-scripts
			- run: npm run build
			- name: Scan declared exposure surfaces
				run: node dist/cli.js scan --manifest path/to/private-ci/holdout-witness.json --quiet
```

The example pins reviewed Node 24 action releases to full commit SHAs. If a private report is needed for incident triage, write it only into access-controlled runner storage and delete it after review.

## Complete v2 workflow

These commands are copyable from the repository root on a POSIX shell. Outputs are create-only: use fresh paths or remove disposable outputs before repeating the demonstration. Keep `private/` out of version control.

```sh
mkdir -p private public

node dist/cli.js keygen --role approval-authority --private-out private/approval-authority-private.pem --public-out private/approval-authority-public.pem
node dist/cli.js keygen --role witness-issuer --private-out private/witness-private.pem --public-out public/witness-public.pem

node dist/cli.js freeze --manifest examples/basic/holdout-witness.json --subject-id example-subject-2026 --out private/subject-lock.json
node dist/cli.js scope --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --out private/scope-lock.json

node dist/cli.js approve --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --scope-lock private/scope-lock.json --approval-id example-approval-2026 --claim-namespace example-publication-namespace --authority-private-key private/approval-authority-private.pem --out private/approval.json

node dist/cli.js state init --root private/witness-state --namespace-id example-publication-namespace --witness-public-key public/witness-public.pem

node dist/cli.js scan --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --private-report private/scan-report.json

node dist/cli.js baseline create --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --out private/baseline.json
node dist/cli.js scan --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --baseline private/baseline.json --private-report private/baselined-report.json

node dist/cli.js attest --manifest examples/basic/holdout-witness.json --subject-lock private/subject-lock.json --scope-lock private/scope-lock.json --approval private/approval.json --approval-authority-public-key private/approval-authority-public.pem --witness-private-key private/witness-private.pem --state-root private/witness-state --out public/controlled-attestation.json --private-report private/attestation-scan-report.json

node dist/cli.js verify --attestation public/controlled-attestation.json --witness-public-key public/witness-public.pem

node dist/cli.js recover --subject-lock private/subject-lock.json --scope-lock private/scope-lock.json --approval private/approval.json --approval-authority-public-key private/approval-authority-public.pem --witness-public-key public/witness-public.pem --state-root private/witness-state --out public/recovered-controlled-attestation.json
```

`baseline create` is for private triage. `attest` never consumes a baseline or waiver set: it performs a fresh scan bound to the approved scope. `recover` does not rescan or need the witness private key; it validates the signed private claim and republishes the exact stored attestation.

## CLI commands

- `keygen`: create an Ed25519 approval-authority or witness-issuer key pair.
- `freeze`: snapshot exposure artifacts into a private subject lock.
- `scope`: bind the frozen subject, policy, exposure snapshots, and protected snapshots into a private scope lock.
- `approve`: create a time-bounded, authority-signed private approval with opaque public references.
- `state init`: create the protected witness state root and claim namespace.
- `scan`: run a private scan, optionally with a subject lock, baseline, waiver set, and create-only `--private-report` output.
- `baseline create`: rescan and create a private baseline of sorted finding fingerprints.
- `attest`: verify approval bindings, independently rescan without baseline or waivers, claim the approval once, and publish a signed controlled attestation.
- `verify`: validate a controlled attestation against a caller-supplied witness public trust root.
- `recover`: validate the authority approval and signed claim in protected state, then restore the exact attestation without the witness private key.

Run `node dist/cli.js --help` for the exact option list.

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Complete passing scan, valid `pass` attestation, or successful non-verdict command. |
| `1` | Complete failing scan, or a valid controlled attestation whose verdict is `fail`. `attest` may publish a valid fail attestation and return `1`. |
| `2` | CLI, strict-contract, cryptographic, secure-I/O, state, protocol, or output error. Invalid signatures and wrong trust roots return `2`, not a verdict. |
| `3` | Incomplete scan. No authoritative pass/fail findings are claimed. |

CLI stdout is empty for normal commands. `scan` writes a short value-free outcome to stderr unless `--quiet` is supplied. Detailed evidence is written only when `--private-report` is requested.

## Manifest contract

The manifest is a closed v2 object with `kind`, `schemaVersion`, `artifacts`, `edges`, and all ten resource limits. Unknown properties, duplicate JSON keys, unsafe integers, unsupported versions, invalid RFC 6901 pointers, absolute or backslash paths, traversal, unreferenced artifacts, and reverse edge direction are rejected.

See `examples/basic/holdout-witness.json` for a complete accepted manifest. Paths use `/`, are relative to the manifest directory, and must end in `.jsonl`. Every artifact must participate in at least one directed edge from an `exposure` artifact to a `protected` artifact. Every JSON Schema is a structural editor/integration aid; the corresponding shipped runtime parser is authoritative for exact keys and semantic invariants. In particular, exported `parseManifest` is authoritative for manifest cross-field invariants.

## Detector semantics

- `exact-projection`: resolves ordered pointer arrays, preserves JSON types, canonicalizes each complete projection, and reports a blocking finding on equality.
- `normalized-overlap` with `text-v1`: requires strings and applies Unicode NFKC, JavaScript `toLowerCase()`, replacement of non-letter/non-number runs with one space, trim, and whitespace collapse. Equal complete ordered projections are blocking.
- `typed-id-overlap`: compares exact strings or safe integers according to `valueType`; it never coerces between strings and numbers.
- `answer-leakage` with `text-v1`: accepts a string, number, or boolean scalar, normalizes both sides, and reports a blocking finding when the normalized protected target is a substring of the selected normalized exposure field.
- `near-match` with `dice-bigram-v1`: compares normalized strings using multiset Sørensen-Dice bigrams over Unicode code points. `minimumNormalizedLength` is measured in code points and `thresholdPermille` is an integer from 1 through 999. A qualifying result is always `advisory` and `approximate`; exact normalized equality is not excluded and therefore produces similarity `1000` and an advisory when the length requirement is met.

Missing pointers, wrong types, empty protected normalized/string targets, oversized normalized values, or exhausted budgets make the scan incomplete rather than silently skipping a comparison. Advisory findings alone do not fail a complete scan.

Every check evaluates the full Cartesian product of records on its edge. Candidate and work limits are therefore part of the security contract, not performance hints.

## Strict JSON and deterministic encoding

All contract JSON uses the strict parser: duplicate object keys, trailing data, invalid escapes, lone UTF-16 surrogates, non-finite numbers, unsafe integer literals, excessive nesting, and invalid UTF-8 are rejected. JSONL records must be non-empty JSON objects.

Digests and signatures use canonical JSON. Object keys are sorted by raw UTF-16 code-unit order, not locale order; arrays preserve order; strings and finite safe numbers use JSON encoding. Signatures are canonical 64-byte Ed25519 values encoded as 88-character base64.

## Resource budgets

Every manifest supplies these ten limits:

| Limit | v2 hard maximum |
| --- | ---: |
| `maxFiles` | 128 |
| `maxRecordsPerFile` | 250,000 |
| `maxLineBytes` | 1,048,576 |
| `maxTotalBytes` | 268,435,456 |
| `maxProjectedBytes` | 67,108,864 |
| `maxProjectionWorkBytes` | 134,217,728 |
| `maxComparisonWorkBytes` | 134,217,728 |
| `maxCandidates` | 2,000,000 |
| `maxFindings` | 25,000 |
| `maxEvidenceBytes` | 16,777,216 |

The implementation also caps normalized values at 16,384 code points, unique semantic projection descriptors per artifact at 256, total projection check keys per artifact at 256, and one projection at 4 MiB. Any exceeded scan budget produces an incomplete private report with zero authoritative findings.

## Private file and state protection

Private keys, subject locks, scope locks, approvals, baselines, waiver sets, forensic reports, state configuration, and publication claims are private artifacts.

- POSIX permissions are exact: private files must be owned by the current user with mode `0600`, private directories with mode `0700`, and private files must have one hard link. The only temporary exception is a verified two-link publication claim left after a crash between target commit and temporary-name removal; recovery validates the signed claim before removing that residual link.
- Windows ACL enforcement uses an exact protected DACL owned by the current user. The only explicit full-control allow entries are the current user SID, `SYSTEM`, and the built-in Administrators SID; entries are non-inherited, files have no inheritance flags, and directories use object/container inheritance. Existing paths are verified and are not silently repaired.

Outputs use create-only publication. The implementation writes and syncs a uniquely named temporary file, hard-links it to the absent target, removes the temporary name, verifies private permissions where applicable, and syncs the parent directory. Filesystems that cannot provide the required atomic create-only primitive are rejected.

## Public verification

The source repository's public fixture can be checked after building:

```sh
node dist/cli.js verify --attestation reports/example.controlled-attestation.json --witness-public-key examples/basic/witness-public.pem
```

The fixture has verdict `fail`, so successful signature verification returns exit code `1`. A modified attestation, wrong public key, malformed contract, or invalid signature returns `2`.

See `docs/CONTROLLED_ATTESTATION_CONTRACT.md` and `docs/THREAT_MODEL.md` in both the source repository and npm package. Source contributors can also read `TECHNICAL_DESIGN.md`, which is intentionally not shipped in the package.

## Non-goals

No recursive discovery, globs, CSV, remote sources, network calls, plugins, dynamic code, models, embeddings, UI, remediation, transparency log, hardware-backed key custody, or globally append-only replay service.
