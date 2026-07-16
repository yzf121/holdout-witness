# Security policy

## Supported versions

The latest released minor version is supported.

## Reporting

Use GitHub's private vulnerability reporting form at `https://github.com/yzf121/holdout-witness/security/advisories/new`. If that form is unavailable, open a content-free issue requesting a private contact channel; do not disclose vulnerability details in the issue.

Do not attach private holdout rows, raw field values, manifests containing sensitive names, private keys, state directories, or absolute local paths. Provide a minimal synthetic reproduction instead.

## Security boundaries

Holdout Witness is offline and has no runtime dependencies, network client, model, plugin loader, telemetry, or code execution feature. Inputs must be ordinary local files. Symlink components, multiple hard links on private/data inputs, path and physical aliases, containment escapes, read races, malformed strict JSON, and exhausted resource budgets fail closed. Public manifest, public key, and public attestation reads are identity/TOCTOU checked but are not required to be single-link.

The race-resistance claim assumes unprivileged inputs are not concurrently replacing writable ancestor directories. An actor able to rename or replace those directories is inside the host/filesystem administration boundary; use a dedicated protected account or host for hostile workloads.

The private forensic report is sensitive and may contain raw or normalized projected evidence, finding coordinates, private digests, and operational metadata. Do not publish it.

The controlled public attestation is a closed ten-field allowlist signed by the Ed25519 witness issuer. Verification requires a caller-supplied witness public trust root. Creation and recovery also require a separate caller-supplied approval authority public trust root; approval-authority and witness-issuer keys must not be reused.

On POSIX, private files require exact `0600` and private directories exact `0700`. On Windows, private paths require the exact protected DACL implemented by the tool. Existing private paths are verified rather than repaired.

The one-time publication claim is enforced only inside an intact protected state namespace. Holdout Witness does not resist a local administrator who can read or replace keys, delete or roll back claims/state, reset permissions, or modify the installed code. It provides no global transparency or replay-prevention service.
