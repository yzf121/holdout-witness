#!/usr/bin/env node
import path from "node:path";
import {
  computeScopeLock,
  createApproval,
  createBaseline,
  createControlledAttestation,
  freezeSubject,
  generateKeyPair,
  initializeState,
  recoverControlledAttestation,
  runGate,
  verifyControlledAttestation,
} from "./analyzer.js";
import { CryptoContractError } from "./crypto.js";
import { ContractError } from "./manifest.js";
import { SecureIoError } from "./secure-io.js";
import { TOOL_VERSION, type KeyRole } from "./types.js";

const CLI_INVALID = "HW_CLI_INVALID";

class CliError extends Error {
  readonly code = CLI_INVALID;
}

type Command =
  | { name: "keygen"; role: KeyRole; privateOut: string; publicOut: string }
  | { name: "freeze"; manifest: string; subjectId: string; out: string }
  | { name: "scope"; manifest: string; subjectLock: string; out: string }
  | { name: "approve"; manifest: string; subjectLock: string; scopeLock: string; approvalId: string; claimNamespace: string; authorityPrivateKey: string; out: string; expiresAt?: string }
  | { name: "state-init"; root: string; namespaceId: string; witnessPublicKey: string }
  | { name: "scan"; manifest: string; subjectLock?: string; baseline?: string; waivers?: string; privateReport?: string; quiet: boolean }
  | { name: "baseline-create"; manifest: string; subjectLock: string; out: string }
  | { name: "attest"; manifest: string; subjectLock: string; scopeLock: string; approval: string; approvalAuthorityPublicKey: string; witnessPrivateKey: string; stateRoot: string; out: string; privateReport?: string }
  | { name: "recover"; subjectLock: string; scopeLock: string; approval: string; approvalAuthorityPublicKey: string; witnessPublicKey: string; stateRoot: string; out: string }
  | { name: "verify"; attestation: string; witnessPublicKey: string }
  | { name: "help" }
  | { name: "version" };

function optionMap(args: string[], flags: readonly string[] = []): Map<string, string | true> {
  const flagSet = new Set(flags); const output = new Map<string, string | true>();
  for (let index = 0; index < args.length; index += 1) { const argument = args[index] as string; if (flagSet.has(argument)) { if (output.has(argument)) throw new CliError(); output.set(argument, true); continue; } if (!argument.startsWith("--") || output.has(argument)) throw new CliError(); const value = args[index + 1]; if (value === undefined || value.startsWith("--")) throw new CliError(); output.set(argument, value); index += 1; }
  return output;
}
function required(options: Map<string, string | true>, key: string): string { const value = options.get(key); if (typeof value !== "string") throw new CliError(); return value; }
function optional(options: Map<string, string | true>, key: string): string | undefined { const value = options.get(key); if (value === undefined) return undefined; if (typeof value !== "string") throw new CliError(); return value; }
function only(options: Map<string, string | true>, allowed: string[]): void { const set = new Set(allowed); if ([...options.keys()].some((key) => !set.has(key))) throw new CliError(); }

function parseArgs(argv: string[]): Command {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") return { name: "help" };
  if (argv[0] === "--version" || argv[0] === "-v") return { name: "version" };
  const [command, ...rest] = argv;
  if (command === "keygen") { const options = optionMap(rest); only(options, ["--role", "--private-out", "--public-out"]); const role = required(options, "--role"); if (role !== "approval-authority" && role !== "witness-issuer") throw new CliError(); return { name: "keygen", role, privateOut: required(options, "--private-out"), publicOut: required(options, "--public-out") }; }
  if (command === "freeze") { const options = optionMap(rest); only(options, ["--manifest", "--subject-id", "--out"]); return { name: "freeze", manifest: required(options, "--manifest"), subjectId: required(options, "--subject-id"), out: required(options, "--out") }; }
  if (command === "scope") { const options = optionMap(rest); only(options, ["--manifest", "--subject-lock", "--out"]); return { name: "scope", manifest: required(options, "--manifest"), subjectLock: required(options, "--subject-lock"), out: required(options, "--out") }; }
  if (command === "approve") { const options = optionMap(rest); only(options, ["--manifest", "--subject-lock", "--scope-lock", "--approval-id", "--claim-namespace", "--authority-private-key", "--out", "--expires-at"]); const expiresAt = optional(options, "--expires-at"); return { name: "approve", manifest: required(options, "--manifest"), subjectLock: required(options, "--subject-lock"), scopeLock: required(options, "--scope-lock"), approvalId: required(options, "--approval-id"), claimNamespace: required(options, "--claim-namespace"), authorityPrivateKey: required(options, "--authority-private-key"), out: required(options, "--out"), ...(expiresAt === undefined ? {} : { expiresAt }) }; }
  if (command === "state" && rest[0] === "init") { const options = optionMap(rest.slice(1)); only(options, ["--root", "--namespace-id", "--witness-public-key"]); return { name: "state-init", root: required(options, "--root"), namespaceId: required(options, "--namespace-id"), witnessPublicKey: required(options, "--witness-public-key") }; }
  if (command === "scan") { const options = optionMap(rest, ["--quiet"]); only(options, ["--manifest", "--subject-lock", "--baseline", "--waivers", "--private-report", "--quiet"]); const subjectLock = optional(options, "--subject-lock"); const baseline = optional(options, "--baseline"); const waivers = optional(options, "--waivers"); const privateReport = optional(options, "--private-report"); return { name: "scan", manifest: required(options, "--manifest"), ...(subjectLock === undefined ? {} : { subjectLock }), ...(baseline === undefined ? {} : { baseline }), ...(waivers === undefined ? {} : { waivers }), ...(privateReport === undefined ? {} : { privateReport }), quiet: options.get("--quiet") === true }; }
  if (command === "baseline" && rest[0] === "create") { const options = optionMap(rest.slice(1)); only(options, ["--manifest", "--subject-lock", "--out"]); return { name: "baseline-create", manifest: required(options, "--manifest"), subjectLock: required(options, "--subject-lock"), out: required(options, "--out") }; }
  if (command === "attest") { const options = optionMap(rest); only(options, ["--manifest", "--subject-lock", "--scope-lock", "--approval", "--approval-authority-public-key", "--witness-private-key", "--state-root", "--out", "--private-report"]); const privateReport = optional(options, "--private-report"); return { name: "attest", manifest: required(options, "--manifest"), subjectLock: required(options, "--subject-lock"), scopeLock: required(options, "--scope-lock"), approval: required(options, "--approval"), approvalAuthorityPublicKey: required(options, "--approval-authority-public-key"), witnessPrivateKey: required(options, "--witness-private-key"), stateRoot: required(options, "--state-root"), out: required(options, "--out"), ...(privateReport === undefined ? {} : { privateReport }) }; }
  if (command === "recover") { const options = optionMap(rest); only(options, ["--subject-lock", "--scope-lock", "--approval", "--approval-authority-public-key", "--witness-public-key", "--state-root", "--out"]); return { name: "recover", subjectLock: required(options, "--subject-lock"), scopeLock: required(options, "--scope-lock"), approval: required(options, "--approval"), approvalAuthorityPublicKey: required(options, "--approval-authority-public-key"), witnessPublicKey: required(options, "--witness-public-key"), stateRoot: required(options, "--state-root"), out: required(options, "--out") }; }
  if (command === "verify") { const options = optionMap(rest); only(options, ["--attestation", "--witness-public-key"]); return { name: "verify", attestation: required(options, "--attestation"), witnessPublicKey: required(options, "--witness-public-key") }; }
  throw new CliError();
}

function usage(): string {
  return [
    `Holdout Witness ${TOOL_VERSION}`,
    "Usage:",
    "  holdout-witness keygen --role approval-authority|witness-issuer --private-out <pem> --public-out <pem>",
    "  holdout-witness freeze --manifest <json> --subject-id <id> --out <json>",
    "  holdout-witness scope --manifest <json> --subject-lock <json> --out <json>",
    "  holdout-witness approve --manifest <json> --subject-lock <json> --scope-lock <json> --approval-id <id> --claim-namespace <id> --authority-private-key <pem> --out <json> [--expires-at <RFC3339>]",
    "  holdout-witness state init --root <dir> --namespace-id <id> --witness-public-key <pem>",
    "  holdout-witness scan --manifest <json> [--subject-lock <json>] [--baseline <json>] [--waivers <json>] [--private-report <json>] [--quiet]",
    "  holdout-witness baseline create --manifest <json> --subject-lock <json> --out <json>",
    "  holdout-witness attest --manifest <json> --subject-lock <json> --scope-lock <json> --approval <json> --approval-authority-public-key <pem> --witness-private-key <pem> --state-root <dir> --out <json> [--private-report <json>]",
    "  holdout-witness recover --subject-lock <json> --scope-lock <json> --approval <json> --approval-authority-public-key <pem> --witness-public-key <pem> --state-root <dir> --out <json>",
    "  holdout-witness verify --attestation <json> --witness-public-key <pem>",
    "Exit: 0 pass/valid, 1 fail attestation, 2 contract/protocol/output error, 3 incomplete scan",
  ].join("\n");
}
function resolve(cwd: string, value: string): string { return path.resolve(cwd, value); }
function safeErrorCode(error: unknown): string {
  if (error instanceof ContractError || error instanceof SecureIoError || error instanceof CryptoContractError || error instanceof CliError) return error.code;
  return "HW_INTERNAL_ERROR";
}
function writeSafeError(error: unknown): void { process.stderr.write(`Holdout Witness: error ${safeErrorCode(error)}\n`); }

async function main(): Promise<void> {
  let command: Command; try { command = parseArgs(process.argv.slice(2)); } catch (error) { writeSafeError(error); process.exitCode = 2; return; }
  if (command.name === "help") { process.stdout.write(`${usage()}\n`); return; }
  if (command.name === "version") { process.stdout.write(`${TOOL_VERSION}\n`); return; }
  const cwd = process.cwd();
  try {
    if (command.name === "keygen") { await generateKeyPair({ role: command.role, privateKeyPath: resolve(cwd, command.privateOut), publicKeyPath: resolve(cwd, command.publicOut) }); return; }
    if (command.name === "freeze") { await freezeSubject({ manifestPath: resolve(cwd, command.manifest), subjectId: command.subjectId, outPath: resolve(cwd, command.out) }); return; }
    if (command.name === "scope") { await computeScopeLock({ manifestPath: resolve(cwd, command.manifest), subjectLockPath: resolve(cwd, command.subjectLock), outPath: resolve(cwd, command.out) }); return; }
    if (command.name === "approve") { await createApproval({ manifestPath: resolve(cwd, command.manifest), subjectLockPath: resolve(cwd, command.subjectLock), scopeLockPath: resolve(cwd, command.scopeLock), approvalId: command.approvalId, claimNamespaceId: command.claimNamespace, authorityPrivateKeyPath: resolve(cwd, command.authorityPrivateKey), outPath: resolve(cwd, command.out), ...(command.expiresAt === undefined ? {} : { expiresAt: command.expiresAt }) }); return; }
    if (command.name === "state-init") { await initializeState({ rootPath: resolve(cwd, command.root), claimNamespaceId: command.namespaceId, witnessPublicKeyPath: resolve(cwd, command.witnessPublicKey) }); return; }
    if (command.name === "baseline-create") { await createBaseline({ manifestPath: resolve(cwd, command.manifest), subjectLockPath: resolve(cwd, command.subjectLock), outPath: resolve(cwd, command.out) }); return; }
    if (command.name === "verify") { const attestation = await verifyControlledAttestation({ attestationPath: resolve(cwd, command.attestation), witnessPublicKeyPath: resolve(cwd, command.witnessPublicKey) }); process.exitCode = attestation.verdict === "pass" ? 0 : 1; return; }
    if (command.name === "attest") { const attestation = await createControlledAttestation({ manifestPath: resolve(cwd, command.manifest), subjectLockPath: resolve(cwd, command.subjectLock), scopeLockPath: resolve(cwd, command.scopeLock), approvalPath: resolve(cwd, command.approval), approvalAuthorityPublicKeyPath: resolve(cwd, command.approvalAuthorityPublicKey), witnessPrivateKeyPath: resolve(cwd, command.witnessPrivateKey), stateRootPath: resolve(cwd, command.stateRoot), outPath: resolve(cwd, command.out), ...(command.privateReport === undefined ? {} : { privateReportPath: resolve(cwd, command.privateReport) }) }); process.exitCode = attestation.verdict === "pass" ? 0 : 1; return; }
    if (command.name === "recover") { const attestation = await recoverControlledAttestation({ subjectLockPath: resolve(cwd, command.subjectLock), scopeLockPath: resolve(cwd, command.scopeLock), approvalPath: resolve(cwd, command.approval), approvalAuthorityPublicKeyPath: resolve(cwd, command.approvalAuthorityPublicKey), witnessPublicKeyPath: resolve(cwd, command.witnessPublicKey), stateRootPath: resolve(cwd, command.stateRoot), outPath: resolve(cwd, command.out) }); process.exitCode = attestation.verdict === "pass" ? 0 : 1; return; }
    const summary = await runGate({ manifestPath: resolve(cwd, command.manifest), ...(command.subjectLock === undefined ? {} : { subjectLockPath: resolve(cwd, command.subjectLock) }), ...(command.baseline === undefined ? {} : { baselinePath: resolve(cwd, command.baseline) }), ...(command.waivers === undefined ? {} : { waiverPath: resolve(cwd, command.waivers) }), ...(command.privateReport === undefined ? {} : { privateReportPath: resolve(cwd, command.privateReport) }) }); if (!command.quiet) process.stderr.write(`Holdout Witness: ${summary.outcome}\n`); process.exitCode = summary.exitCode;
  } catch (error) { writeSafeError(error); process.exitCode = 2; }
}

await main().catch((error: unknown) => { writeSafeError(error); process.exitCode = 2; });
