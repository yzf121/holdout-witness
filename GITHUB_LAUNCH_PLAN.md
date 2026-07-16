# GitHub Launch Plan

## Repository

- Name: `holdout-witness`
- Owner: `yzf121`
- Description: Offline holdout exposure scanning with private forensic reports and controlled Ed25519 attestations.
- License: MIT

## Topics

`evaluation`, `holdout`, `data-leakage`, `benchmark`, `ai-safety`, `mlops`, `security`, `attestation`, `ed25519`, `local-first`, `typescript`, `ci`

## Positioning

Holdout Witness detects explicit overlap between protected evaluation data and declared exposure artifacts. It keeps projected evidence private and emits a deliberately narrow signed public attestation. It does not claim to prove global non-contamination or replace access control, transparency logs, or dataset governance.

## Launch proof points

- Offline, zero runtime dependencies, no telemetry.
- Five detector families with fail-closed resource accounting.
- Separate approval authority and witness issuer trust roots.
- Strict JSON and deterministic Node.js 24 / Unicode 17 normalization profile.
- Private forensic report separated from a ten-field public attestation.
- Replay-safe protected local claim namespace with crash recovery.
- Windows and POSIX private-storage enforcement.
- Real npm tarball fresh-install and protocol lifecycle validation.

## Demo path

1. Install Node.js 24.
2. Run the clean example to observe exit code 0.
3. Run the basic exposure example to produce a private report.
4. Follow freeze, scope, approve, state, attest, verify, and recover commands from the README.
5. Inspect the public attestation and compare it with the private report boundary.

## Release checklist

- [ ] Exact release tree committed in an independent repository.
- [ ] Clean clone passes `npm ci --ignore-scripts` and `npm run validate`.
- [ ] `npm audit` reports zero vulnerabilities.
- [ ] Normal `npm pack` succeeds and the tarball matches the allowlist.
- [ ] Architecture, Security, QA/Release, Docs/Growth, and Final Gatekeeper all return Ship.
- [ ] GitHub repository existence checked immediately before creation.
- [ ] `main` pushed and Ubuntu/Windows CI green.
- [ ] Annotated `v2.0.0` tag pushed and tag CI green.
- [ ] GitHub Release created as final, not draft or prerelease.

## Launch post draft

I built Holdout Witness, an offline CLI for detecting when private holdout or evaluation records appear in declared training, prompt, RAG, cache, or other exposure artifacts.

The key design boundary is publication safety: detailed evidence stays in a private forensic report, while teams may publish a narrow Ed25519-signed attestation backed by an independently signed approval and a protected local claim ledger.

It has zero runtime dependencies, performs no network calls, runs on Node.js 24, and ships with strict resource budgets plus Windows/POSIX storage checks.

## Chinese launch post draft

我开发了 Holdout Witness：一个离线检查私有 holdout / evaluation 数据是否出现在训练集、提示语料、RAG、缓存等显式 exposure artifacts 中的 CLI。

它最重要的边界不是“多报几个相似项”，而是把详细证据保留在私有取证报告中，只允许发布一个范围非常窄、由 Ed25519 签名的公开证明；审批方和见证方使用独立信任根，并由受保护的本地 claim ledger 防止重复或冲突发布。

项目零运行时依赖、不联网、不遥测，固定 Node.js 24，并对 Windows/POSIX 私有存储和资源预算执行 fail-closed 检查。
