import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const manifest = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
const expectedFiles = ["dist", "schemas", "docs", "examples", "LICENSE", "README.md", "SECURITY.md"];
const requiredPackedFiles = [
  "package.json", "README.md", "LICENSE", "SECURITY.md", "dist/cli.js", "dist/index.js", "dist/index.d.ts",
  "schemas/manifest.schema.json", "schemas/controlled-attestation.schema.json", "docs/CONTROLLED_ATTESTATION_CONTRACT.md",
  "docs/THREAT_MODEL.md", "examples/basic/holdout-witness.json", "examples/basic/exposure.jsonl",
  "examples/basic/protected.jsonl", "examples/basic/witness-public.pem", "examples/clean/holdout-witness.json",
  "examples/clean/exposure.jsonl", "examples/clean/protected.jsonl",
];
const runtimeDependencyFields = ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"];
const forbiddenSegments = new Set(["private", "research", "reports", "tests", "scripts", "src", "state", "key", "keys"]);
const temporary = mkdtempSync(path.join(os.tmpdir(), "holdout-witness-package-"));
const packDirectory = path.join(temporary, "pack");
const consumerDirectory = path.join(temporary, "consumer");
const lifecycleDirectory = path.join(consumerDirectory, "lifecycle");
const nodeExecutable = process.execPath;
const npmCli = process.env.npm_execpath ?? path.resolve(path.dirname(process.execPath), "node_modules", "npm", "bin", "npm-cli.js");
const tscCli = path.join(root, "node_modules", "typescript", "bin", "tsc");

function assert(condition, message) { if (!condition) throw new Error(message); }
function normalizedPath(value) { return value.split(path.sep).join("/").replace(/^\.\//u, ""); }
function run(executable, args, options = {}) {
  const result = spawnSync(executable, args, { cwd: options.cwd ?? root, encoding: "utf8", windowsHide: true, env: options.env ?? process.env, maxBuffer: 16 * 1024 * 1024 });
  if (result.error !== undefined) throw result.error;
  const output = { status: result.status ?? 2, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
  if (options.expectedStatus !== undefined) assert(output.status === options.expectedStatus, `${options.label ?? executable} exited ${output.status}`);
  return output;
}
function runNpm(args, options = {}) { return run(nodeExecutable, [npmCli, ...args], options); }
function assertSilentSuccess(result, label) { assert(result.status === 0, `${label} exited ${result.status}`); assert(result.stdout === "", `${label} wrote stdout`); assert(result.stderr === "", `${label} wrote stderr`); }
function assertNoLeak(result, secrets, label) { const combined = `${result.stdout}\n${result.stderr}`; for (const secret of secrets) assert(!combined.includes(secret), `${label} leaked private data`); }
function writeJson(filePath, value) { writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, "utf8"); }
function cli(binaryPath, args, expectedStatus, secrets, label) { const result = run(nodeExecutable, [binaryPath, ...args], { cwd: lifecycleDirectory }); assert(result.status === expectedStatus, `${label} exited ${result.status}`); assertNoLeak(result, secrets, label); return result; }

try {
  assert(manifest.version === "2.0.0", "package version must be 2.0.0");
  assert(!Object.hasOwn(manifest, "private"), "package must not declare private");
  for (const field of runtimeDependencyFields) assert(!Object.hasOwn(manifest, field), `runtime dependency field ${field} is forbidden`);
  assert(JSON.stringify(manifest.files) === JSON.stringify(expectedFiles), "package files allowlist is invalid");
  assert(JSON.stringify(manifest.bin) === JSON.stringify({ "holdout-witness": "./dist/cli.js" }), "package bin is invalid");
  assert(manifest.main === "./dist/index.js", "package main is invalid");
  assert(manifest.types === "./dist/index.d.ts", "package types is invalid");
  assert(JSON.stringify(manifest.exports) === JSON.stringify({ ".": { types: "./dist/index.d.ts", import: "./dist/index.js" } }), "package exports is invalid");
  assert(JSON.stringify(manifest.engines) === JSON.stringify({ node: ">=24 <25" }), "package engines is invalid");
  assert(JSON.stringify(manifest.repository) === JSON.stringify({ type: "git", url: "git+https://github.com/yzf121/holdout-witness.git" }), "package repository is invalid");
  assert(manifest.homepage === "https://github.com/yzf121/holdout-witness#readme", "package homepage is invalid");
  assert(JSON.stringify(manifest.bugs) === JSON.stringify({ url: "https://github.com/yzf121/holdout-witness/issues" }), "package bugs is invalid");
  assert(manifest.scripts?.prepack === "npm run validate", "prepack must enforce the complete release gate");

  mkdirSync(packDirectory); mkdirSync(consumerDirectory);
  const packedResult = runNpm(["pack", "--json", "--ignore-scripts", "--pack-destination", packDirectory], { cwd: root, expectedStatus: 0, label: "npm pack" });
  const packed = JSON.parse(packedResult.stdout)[0];
  assert(packed?.filename === "holdout-witness-2.0.0.tgz", "unexpected tarball filename");
  const tarballPath = path.join(packDirectory, packed.filename);
  assert(existsSync(tarballPath), "tarball was not created in the temporary directory");
  assert(!existsSync(path.join(root, packed.filename)), "tarball polluted the project root");
  const packedPaths = packed.files.map((file) => normalizedPath(file.path));
  const packedPathSet = new Set(packedPaths);
  for (const required of requiredPackedFiles) assert(packedPathSet.has(required), `packed artifact missing ${required}`);
  for (const packedPath of packedPaths) {
    const segments = packedPath.toLowerCase().split("/");
    const allowed = packedPath === "package.json" || ["LICENSE", "README.md", "SECURITY.md"].includes(packedPath) || ["dist", "schemas", "docs", "examples"].includes(segments[0]);
    assert(allowed, `packed artifact is outside allowlist: ${packedPath}`);
    assert(segments.find((segment) => forbiddenSegments.has(segment)) === undefined, `forbidden packed path ${packedPath}`);
  }

  writeJson(path.join(consumerDirectory, "package.json"), { name: "holdout-witness-package-consumer", version: "1.0.0", private: true, type: "module" });
  runNpm(["install", "--ignore-scripts", "--no-audit", "--no-fund", tarballPath], { cwd: consumerDirectory, expectedStatus: 0, label: "npm install" });
  const installedRoot = path.join(consumerDirectory, "node_modules", manifest.name);
  const installedManifest = JSON.parse(readFileSync(path.join(installedRoot, "package.json"), "utf8"));
  assert(installedManifest.version === manifest.version, "installed package version mismatch");
  const binaryPath = path.join(installedRoot, "dist", "cli.js");

  const quickstartDirectory = path.join(consumerDirectory, "quickstart");
  const quickstartPrivateDirectory = path.join(consumerDirectory, "quickstart-private");
  mkdirSync(quickstartDirectory); mkdirSync(quickstartPrivateDirectory);
  for (const fileName of ["holdout-witness.json", "exposure.jsonl", "protected.jsonl"]) copyFileSync(path.join(installedRoot, "examples", "clean", fileName), path.join(quickstartDirectory, fileName));
  const quickstart = run(nodeExecutable, [binaryPath, "scan", "--manifest", path.join(quickstartDirectory, "holdout-witness.json"), "--private-report", path.join(quickstartPrivateDirectory, "report.json")], { cwd: consumerDirectory });
  assert(quickstart.status === 0 && quickstart.stdout === "" && quickstart.stderr === "Holdout Witness: pass\n", "installed quickstart failed");
  assert(JSON.parse(readFileSync(path.join(quickstartPrivateDirectory, "report.json"), "utf8")).outcome === "pass", "installed quickstart report failed");

  const apiSmokePath = path.join(consumerDirectory, "api-smoke.mjs");
  writeFileSync(apiSmokePath, [`import * as api from ${JSON.stringify(manifest.name)};`, `const required = ${JSON.stringify(["runGate", "createControlledAttestation", "verifyControlledAttestation", "recoverControlledAttestation", "parseManifest", "verifyControlledAttestationObject", "TOOL_VERSION", "NORMALIZATION_RUNTIME", "ContractError", "SecureIoError", "CryptoContractError"])};`, `for (const name of required) if (!(name in api)) throw new Error(\`missing export \${name}\`);`, `if (api.TOOL_VERSION !== "2.0.0") throw new Error("invalid tool version");`, `if (api.NORMALIZATION_RUNTIME.nodeMajor !== 24 || api.NORMALIZATION_RUNTIME.unicodeVersion !== "17.0") throw new Error("invalid normalization runtime");`].join("\n"), "utf8");
  assertSilentSuccess(run(nodeExecutable, [apiSmokePath], { cwd: consumerDirectory }), "ESM API smoke");

  const typeSmokePath = path.join(consumerDirectory, "type-smoke.ts");
  writeFileSync(typeSmokePath, [`import { TOOL_VERSION, parseManifest, runGate, type CheckSpec, type ControlledAttestation, type GateSummary, type Limits, type Manifest } from ${JSON.stringify(manifest.name)};`, `const version: "2.0.0" = TOOL_VERSION;`, `const summary: Promise<GateSummary> = runGate({ manifestPath: "manifest.json" });`, `const parsed: Manifest = parseManifest({ kind: "holdout-witness-manifest", schemaVersion: version, artifacts: [], edges: [], limits: {} });`, `const check = null as CheckSpec | null;`, `const limits = null as Limits | null;`, `const attestation = null as ControlledAttestation | null;`, `void summary; void parsed; void check; void limits; void attestation;`].join("\n"), "utf8");
  writeJson(path.join(consumerDirectory, "tsconfig.json"), { compilerOptions: { target: "ES2022", module: "NodeNext", moduleResolution: "NodeNext", strict: true, noEmit: true, skipLibCheck: true }, files: ["type-smoke.ts"] });
  assertSilentSuccess(run(nodeExecutable, [tscCli, "-p", path.join(consumerDirectory, "tsconfig.json")], { cwd: consumerDirectory }), "TypeScript consumer");

  const help = run(nodeExecutable, [binaryPath, "--help"], { cwd: consumerDirectory });
  assert(help.status === 0 && help.stderr === "" && help.stdout.includes("Holdout Witness 2.0.0") && help.stdout.includes("holdout-witness recover") && help.stdout.includes("--expires-at <RFC3339>") && help.stdout.includes("--quiet"), "installed --help failed");
  const version = run(nodeExecutable, [binaryPath, "--version"], { cwd: consumerDirectory });
  assert(version.status === 0 && version.stderr === "" && version.stdout === "2.0.0\n", "installed --version failed");

  mkdirSync(lifecycleDirectory); mkdirSync(path.join(lifecycleDirectory, "data")); mkdirSync(path.join(lifecycleDirectory, "private")); mkdirSync(path.join(lifecycleDirectory, "public"));
  const secret = "FRESH_INSTALL_PRIVATE_HOLDOUT_VALUE_DO_NOT_PRINT";
  const protectedAbsolutePath = path.join(lifecycleDirectory, "data", "protected.jsonl");
  const exposureAbsolutePath = path.join(lifecycleDirectory, "data", "exposure.jsonl");
  const secrets = [secret, lifecycleDirectory, protectedAbsolutePath, exposureAbsolutePath];
  writeFileSync(exposureAbsolutePath, `${JSON.stringify({ id: "public-training-value" })}\n`, "utf8");
  writeFileSync(protectedAbsolutePath, `${JSON.stringify({ id: secret })}\n`, "utf8");
  writeJson(path.join(lifecycleDirectory, "data", "manifest.json"), { kind: "holdout-witness-manifest", schemaVersion: "2.0.0", artifacts: [{ id: "exposure", role: "exposure", path: "exposure.jsonl", format: "jsonl" }, { id: "protected", role: "protected", path: "protected.jsonl", format: "jsonl" }], edges: [{ id: "edge", from: "exposure", to: "protected", checks: [{ id: "typed-id", kind: "typed-id-overlap", valueType: "string", exposurePointer: "/id", protectedPointer: "/id" }] }], limits: { maxFiles: 2, maxRecordsPerFile: 10, maxLineBytes: 1024, maxTotalBytes: 1048576, maxProjectedBytes: 1048576, maxProjectionWorkBytes: 1048576, maxComparisonWorkBytes: 1048576, maxCandidates: 100, maxFindings: 10, maxEvidenceBytes: 1048576 } });

  const scan = cli(binaryPath, ["scan", "--manifest", "data/manifest.json", "--private-report", "private/scan-report.json"], 0, secrets, "installed scan");
  assert(scan.stdout === "" && scan.stderr === "Holdout Witness: pass\n", "installed scan output contract failed");
  const scanReport = JSON.parse(readFileSync(path.join(lifecycleDirectory, "private", "scan-report.json"), "utf8"));
  assert(scanReport.completion === "complete" && scanReport.outcome === "pass" && scanReport.findings.length === 0, "installed private report contract failed");

  assertSilentSuccess(cli(binaryPath, ["keygen", "--role", "approval-authority", "--private-out", "private/authority-private.pem", "--public-out", "private/authority-public.pem"], 0, secrets, "installed approval keygen"), "installed approval keygen");
  assertSilentSuccess(cli(binaryPath, ["keygen", "--role", "witness-issuer", "--private-out", "private/witness-private.pem", "--public-out", "public/witness-public.pem"], 0, secrets, "installed witness keygen"), "installed witness keygen");
  assertSilentSuccess(cli(binaryPath, ["freeze", "--manifest", "data/manifest.json", "--subject-id", "fresh-install-subject-reference", "--out", "private/subject.json"], 0, secrets, "installed freeze"), "installed freeze");
  assertSilentSuccess(cli(binaryPath, ["scope", "--manifest", "data/manifest.json", "--subject-lock", "private/subject.json", "--out", "private/scope.json"], 0, secrets, "installed scope"), "installed scope");
  assertSilentSuccess(cli(binaryPath, ["approve", "--manifest", "data/manifest.json", "--subject-lock", "private/subject.json", "--scope-lock", "private/scope.json", "--approval-id", "fresh-install-approval-reference", "--claim-namespace", "fresh-install-namespace-reference", "--authority-private-key", "private/authority-private.pem", "--out", "private/approval.json"], 0, secrets, "installed approve"), "installed approve");
  assertSilentSuccess(cli(binaryPath, ["state", "init", "--root", "state", "--namespace-id", "fresh-install-namespace-reference", "--witness-public-key", "public/witness-public.pem"], 0, secrets, "installed state init"), "installed state init");
  assertSilentSuccess(cli(binaryPath, ["attest", "--manifest", "data/manifest.json", "--subject-lock", "private/subject.json", "--scope-lock", "private/scope.json", "--approval", "private/approval.json", "--approval-authority-public-key", "private/authority-public.pem", "--witness-private-key", "private/witness-private.pem", "--state-root", "state", "--out", "public/attestation.json", "--private-report", "private/attest-report.json"], 0, secrets, "installed attest"), "installed attest");
  assertSilentSuccess(cli(binaryPath, ["verify", "--attestation", "public/attestation.json", "--witness-public-key", "public/witness-public.pem"], 0, secrets, "installed verify"), "installed verify");
  rmSync(path.join(lifecycleDirectory, "private", "witness-private.pem"));
  assertSilentSuccess(cli(binaryPath, ["recover", "--subject-lock", "private/subject.json", "--scope-lock", "private/scope.json", "--approval", "private/approval.json", "--approval-authority-public-key", "private/authority-public.pem", "--witness-public-key", "public/witness-public.pem", "--state-root", "state", "--out", "public/recovered-attestation.json"], 0, secrets, "installed recover"), "installed recover");
  assert(readFileSync(path.join(lifecycleDirectory, "public", "recovered-attestation.json"), "utf8") === readFileSync(path.join(lifecycleDirectory, "public", "attestation.json"), "utf8"), "recovered attestation differs");

  const committedDirectory = path.join(consumerDirectory, "committed-public-fixture");
  mkdirSync(committedDirectory);
  copyFileSync(path.join(root, "reports", "example.controlled-attestation.json"), path.join(committedDirectory, "attestation.json"));
  copyFileSync(path.join(root, "examples", "basic", "witness-public.pem"), path.join(committedDirectory, "witness-public.pem"));
  const committedVerify = run(nodeExecutable, [binaryPath, "verify", "--attestation", "attestation.json", "--witness-public-key", "witness-public.pem"], { cwd: committedDirectory });
  assert(committedVerify.status === 1 && committedVerify.stdout === "" && committedVerify.stderr === "", "committed fail attestation verification failed");
  assertNoLeak(committedVerify, [...secrets, root], "committed fail attestation verification");
  assert(readdirSync(packDirectory).length === 1, "pack directory contains unexpected artifacts");
} finally {
  rmSync(temporary, { recursive: true, force: true });
}

process.stdout.write("package contract valid\n");
