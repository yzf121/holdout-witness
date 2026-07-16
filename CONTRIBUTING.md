# Contributing

Holdout Witness favors a small, closed contract over extensibility.

1. Use Node.js 24.x with Unicode 17.0.
2. Run `npm ci --ignore-scripts`.
3. Keep runtime dependencies at zero.
4. Add deterministic tests for behavior changes.
5. Run `npm run validate` and `npm audit`.
6. Never add network access, models, plugins, CSV, SARIF, JUnit, Markdown reporting, UI code, or raw-value diagnostics.

Security-sensitive changes must cover strict parsing, privacy-safe output, budget exhaustion, symlink/containment behavior, and incomplete-input precedence.
