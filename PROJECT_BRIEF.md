# Project brief

**Name:** Holdout Witness

**Problem:** Private evaluation holdouts can silently leak into training and prompt-adjacent artifacts, invalidating reported quality.

**User:** Evaluation engineers and maintainers who need a local, inspectable integrity gate without uploading private rows.

**v2 promise:** Given a strict manifest of explicit JSONL artifacts and exposure-to-protected checks, produce a sensitive private forensic report for local investigation and, only through a separately approved Ed25519 protocol, a minimal controlled public attestation.

**Non-goals:** broad data discovery, CSV, remote sources, plugins, embeddings/models, UI, remediation, or alternative reporters.

**Success criteria:** zero network and runtime dependencies; complete tests for detectors, strict contracts, filesystem controls, signing, claim, and recovery behavior; and no private evidence, private identifiers, digests, or paths in the controlled public attestation.
