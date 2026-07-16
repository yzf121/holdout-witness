import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { beforeAll, describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
const projectRoot = path.resolve(import.meta.dirname, "..");
const cliPath = path.join(projectRoot, "dist", "cli.js");

interface CliFixture { root: string; data: string; output: string; secret: string }
interface CliResult { stdout: string; stderr: string; code: number }

beforeAll(async () => {
  await execFileAsync(process.execPath, [path.join(projectRoot, "node_modules", "typescript", "bin", "tsc"), "-p", path.join(projectRoot, "tsconfig.json")], { cwd: projectRoot });
});

async function cliFixture(blocking = false): Promise<CliFixture> {
  const root = await mkdtemp(path.join(os.tmpdir(), "holdout-witness-cli-v2-"));
  const data = path.join(root, "data");
  const output = path.join(root, "output");
  const secret = "PRIVATE_CLI_VALUE_DO_NOT_PRINT";
  await mkdir(data);
  await mkdir(output);
  await writeFile(path.join(data, "exposure.jsonl"), `${JSON.stringify({ id: blocking ? secret : "public-training-value" })}\n`);
  await writeFile(path.join(data, "protected.jsonl"), `${JSON.stringify({ id: secret })}\n`);
  await writeFile(path.join(data, "manifest.json"), JSON.stringify({
    kind: "holdout-witness-manifest",
    schemaVersion: "2.0.0",
    artifacts: [
      { id: "exposure", role: "exposure", path: "exposure.jsonl", format: "jsonl" },
      { id: "protected", role: "protected", path: "protected.jsonl", format: "jsonl" },
    ],
    edges: [{ id: "edge", from: "exposure", to: "protected", checks: [{ id: "typed-id", kind: "typed-id-overlap", valueType: "string", exposurePointer: "/id", protectedPointer: "/id" }] }],
    limits: { maxFiles: 2, maxRecordsPerFile: 10, maxLineBytes: 1024, maxTotalBytes: 1024 * 1024, maxProjectedBytes: 1024 * 1024, maxProjectionWorkBytes: 1024 * 1024, maxComparisonWorkBytes: 1024 * 1024, maxCandidates: 100, maxFindings: 10, maxEvidenceBytes: 1024 * 1024 },
  }), "utf8");
  return { root, data, output, secret };
}

async function run(args: string[], cwd: string): Promise<CliResult> {
  try {
    const result = await execFileAsync(process.execPath, [cliPath, ...args], { cwd, windowsHide: true });
    return { stdout: result.stdout, stderr: result.stderr, code: 0 };
  } catch (error) {
    const failure = error as { stdout?: string; stderr?: string; code?: number };
    return { stdout: failure.stdout ?? "", stderr: failure.stderr ?? "", code: failure.code ?? 2 };
  }
}

function expectNoLeak(result: CliResult, fixture: CliFixture): void {
  for (const output of [result.stdout, result.stderr]) {
    expect(output).not.toContain(fixture.secret);
    expect(output).not.toContain(fixture.root);
    expect(output).not.toContain(fixture.data);
    expect(output).not.toContain(fixture.output);
  }
}

async function expectSuccess(args: string[], fixture: CliFixture): Promise<CliResult> {
  const result = await run(args, fixture.root);
  expect(result.code).toBe(0);
  expectNoLeak(result, fixture);
  return result;
}

describe("CLI v2", () => {
  it("runs the real keygen/freeze/scope/approve/state/scan/baseline/attest/verify flow", async () => {
    const input = await cliFixture(false);
    await expectSuccess(["keygen", "--role", "approval-authority", "--private-out", "output/authority-private.pem", "--public-out", "output/authority-public.pem"], input);
    await expectSuccess(["keygen", "--role", "witness-issuer", "--private-out", "output/witness-private.pem", "--public-out", "output/witness-public.pem"], input);
    await expectSuccess(["freeze", "--manifest", "data/manifest.json", "--subject-id", "private-subject-reference-0001", "--out", "output/subject.json"], input);
    await expectSuccess(["scope", "--manifest", "data/manifest.json", "--subject-lock", "output/subject.json", "--out", "output/scope.json"], input);
    await expectSuccess(["approve", "--manifest", "data/manifest.json", "--subject-lock", "output/subject.json", "--scope-lock", "output/scope.json", "--approval-id", "approval-reference-0001", "--claim-namespace", "namespace-reference-0001", "--authority-private-key", "output/authority-private.pem", "--out", "output/approval.json", "--expires-at", new Date(Date.now() + 60 * 60 * 1000).toISOString()], input);
    await expectSuccess(["state", "init", "--root", "state", "--namespace-id", "namespace-reference-0001", "--witness-public-key", "output/witness-public.pem"], input);

    const scan = await expectSuccess(["scan", "--manifest", "data/manifest.json", "--subject-lock", "output/subject.json", "--private-report", "output/report.json"], input);
    expect(scan.stdout).toBe("");
    expect(scan.stderr).toBe("Holdout Witness: pass\n");
    await expectSuccess(["baseline", "create", "--manifest", "data/manifest.json", "--subject-lock", "output/subject.json", "--out", "output/baseline.json"], input);
    await expectSuccess(["attest", "--manifest", "data/manifest.json", "--subject-lock", "output/subject.json", "--scope-lock", "output/scope.json", "--approval", "output/approval.json", "--approval-authority-public-key", "output/authority-public.pem", "--witness-private-key", "output/witness-private.pem", "--state-root", "state", "--out", "output/attestation.json", "--private-report", "output/attest-report.json"], input);
    await expectSuccess(["verify", "--attestation", "output/attestation.json", "--witness-public-key", "output/witness-public.pem"], input);
    await rm(path.join(input.output, "witness-private.pem"));
    await expectSuccess(["recover", "--subject-lock", "output/subject.json", "--scope-lock", "output/scope.json", "--approval", "output/approval.json", "--approval-authority-public-key", "output/authority-public.pem", "--witness-public-key", "output/witness-public.pem", "--state-root", "state", "--out", "output/recovered-attestation.json"], input);
    expect(await readFile(path.join(input.output, "recovered-attestation.json"), "utf8")).toBe(await readFile(path.join(input.output, "attestation.json"), "utf8"));

    const attestation = await readFile(path.join(input.output, "attestation.json"), "utf8");
    expect(attestation).not.toContain(input.secret);
    expect(attestation).not.toContain("private-subject-reference-0001");
    expect(attestation).not.toContain("namespace-reference-0001");
    const baseline = JSON.parse(await readFile(path.join(input.output, "baseline.json"), "utf8")) as { schemaVersion: string; findingFingerprints: string[] };
    expect(baseline).toMatchObject({ schemaVersion: "2.0.0", findingFingerprints: [] });
  }, process.platform === "win32" ? 120_000 : 30_000);

  it("returns exit 1 for a complete blocking scan without leaking values or paths", async () => {
    const input = await cliFixture(true);
    const result = await run(["scan", "--manifest", "data/manifest.json"], input.root);
    expect(result).toMatchObject({ code: 1, stdout: "", stderr: "Holdout Witness: fail\n" });
    expectNoLeak(result, input);
  });

  it("returns exit 3 for incomplete input and does not mislabel it as an error", async () => {
    const input = await cliFixture(false);
    await writeFile(path.join(input.data, "protected.jsonl"), "not-json\n", "utf8");
    const result = await run(["scan", "--manifest", "data/manifest.json", "--private-report", "output/incomplete.json"], input.root);
    expect(result).toMatchObject({ code: 3, stdout: "", stderr: "Holdout Witness: incomplete\n" });
    expectNoLeak(result, input);
    expect(JSON.parse(await readFile(path.join(input.output, "incomplete.json"), "utf8"))).toMatchObject({ completion: "incomplete", outcome: "incomplete", exitCode: 3 });
  });

  it("returns stable safe error codes for CLI, contract, secure-I/O, and crypto failures", async () => {
    const input = await cliFixture(false);
    const invalidCli = await run(["scan", "--unknown", input.secret], input.root);
    expect(invalidCli).toMatchObject({ code: 2, stdout: "", stderr: "Holdout Witness: error HW_CLI_INVALID\n" });
    expectNoLeak(invalidCli, input);
    const legacyRecover = await run(["attest", "--recover"], input.root);
    expect(legacyRecover).toMatchObject({ code: 2, stdout: "", stderr: "Holdout Witness: error HW_CLI_INVALID\n" });

    await writeFile(path.join(input.data, "duplicate.json"), '{"kind":"holdout-witness-manifest","kind":"duplicate"}', "utf8");
    const contract = await run(["scan", "--manifest", "data/duplicate.json"], input.root);
    expect(contract).toMatchObject({ code: 2, stdout: "", stderr: "Holdout Witness: error invalid-manifest-json\n" });
    expectNoLeak(contract, input);

    const secureIo = await run(["scan", "--manifest", "data/missing.json"], input.root);
    expect(secureIo).toMatchObject({ code: 2, stdout: "", stderr: "Holdout Witness: error input-unavailable\n" });
    expectNoLeak(secureIo, input);

    await writeFile(path.join(input.output, "not-a-key.pem"), input.secret, "utf8");
    const crypto = await run(["state", "init", "--root", "bad-state", "--namespace-id", "namespace-reference-0001", "--witness-public-key", "output/not-a-key.pem"], input.root);
    expect(crypto).toMatchObject({ code: 2, stdout: "", stderr: "Holdout Witness: error invalid-public-key-pem\n" });
    expectNoLeak(crypto, input);
  });

  it("provides stable help and version output", async () => {
    const help = await run(["--help"], projectRoot);
    expect(help.code).toBe(0);
    expect(help.stderr).toBe("");
    expect(help.stdout).toContain("Holdout Witness 2.0.0");
    expect(help.stdout).toContain("holdout-witness attest");
    expect(help.stdout).toContain("holdout-witness recover");
    expect(help.stdout).toContain("--expires-at <RFC3339>");
    expect(help.stdout).toContain("--quiet");
    expect(help.stdout).toContain("Exit: 0 pass/valid");
    const version = await run(["--version"], projectRoot);
    expect(version).toEqual({ code: 0, stdout: "2.0.0\n", stderr: "" });
  });
});
