# Prior-art research notes

Holdout Witness occupies a deliberately narrow gap between general duplicate detection, data-loss prevention, and evaluation governance.

## Comparison matrix

Research was refreshed against official project documentation on 2026-07-15. The comparison is about declared product scope, not an assertion that adjacent tools are incapable of customization.

| Category / example | Primary documented job | Strong overlap with Holdout Witness | Gap left for Holdout Witness |
| --- | --- | --- | --- |
| NVIDIA NeMo Curator deduplication | Exact, fuzzy MinHash/LSH, and embedding-based semantic duplicate removal for large text datasets | Finds repeated or similar documents at scale | Not a directional `exposure -> protected` policy; no private/public report split, approval authority, one-time claim, or minimal signed verdict |
| BigCode near-deduplication | MinHash-based near deduplication for large code datasets, including distributed workflows | Demonstrates practical contamination-reduction primitives | Optimized for dataset cleanup rather than local fail-closed evaluation governance or externally verifiable sanitized outcomes |
| Gitleaks | Detect credentials and secrets in Git, directories, or stdin with configurable rules and reports | Mature local/CI scanning, baselines, deterministic exit behavior | Targets secret patterns, not structured holdout prompts/IDs/targets or a frozen approved evaluation scope; reports may contain matched material |
| Microsoft Presidio / DLP systems | Detect and transform personally identifiable or policy-sensitive data | Privacy-aware detection and redaction | Usually broad entity/policy discovery rather than exact directional comparison against a private evaluation set and a signed minimal verdict |
| Great Expectations | Validate data quality against declared expectations | Explicit data contracts and CI validation | Checks quality properties inside datasets; does not establish whether protected evaluation records leaked into separate exposure surfaces |
| MLflow evaluation | Evaluate models or datasets and log metrics, visualizations, and artifacts | Evaluation workflow and threshold gates | Measures model behavior after data selection; does not prove the evaluation material remained absent from declared training/RAG/prompt inputs |
| in-toto / SLSA attestations | Standard formats and models for authenticated supply-chain statements | Strong precedent for explicit signed claims and sanitized verification summaries | General attestation frameworks do not perform holdout exposure scans or define this private forensic/public ten-field contract |

Sources:

- https://docs.nvidia.com/nemo/curator/latest/curate-text/process-data/deduplication/index.html
- https://github.com/bigcode-project/bigcode-dataset/tree/main/near_deduplication
- https://github.com/gitleaks/gitleaks
- https://data-privacy-stack.github.io/presidio/
- https://docs.greatexpectations.io/docs/core/introduction/
- https://mlflow.org/docs/latest/ml/evaluation/
- https://github.com/in-toto/attestation
- https://slsa.dev/spec/v1.0/attestation-model

## Narrow product claim

Holdout Witness does not claim a new similarity algorithm, a replacement for deduplication/DLP, or a general attestation standard. Its distinct product boundary is the composition of:

1. explicit directional comparison from declared exposure surfaces to protected holdout artifacts;
2. strict local/offline fail-closed execution with bounded evidence;
3. private forensic output separated from a closed public allowlist;
4. distinct approval-authority and witness-issuer trust roots;
5. claim-first publication and local replay detection inside a protected state namespace.

## Product decision

The MVP chooses explicit artifacts and deterministic local checks over discovery or probabilistic models. This lowers recall compared with embedding-based systems and broad crawlers, but makes privacy, auditability, offline use, reproducibility, and resource bounds understandable.

This document records design research only. It makes no claim of exhaustive market coverage, publication, adoption, or benchmark superiority.
