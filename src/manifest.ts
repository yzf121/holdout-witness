import path from "node:path";
import type {
  AnswerLeakageCheck,
  ArtifactSnapshot,
  ArtifactSpec,
  AttestationApproval,
  CheckSpec,
  ControlledAttestation,
  Digest,
  EdgeSpec,
  ExactProjectionCheck,
  FindingFingerprint,
  FindingRule,
  JsonValue,
  Limits,
  Manifest,
  NearMatchCheck,
  NormalizedOverlapCheck,
  PrivateBaseline,
  PrivateFinding,
  PrivateForensicReport,
  PrivateWaiverSet,
  PublicationClaim,
  ScopeLock,
  SigningIdentity,
  StateConfig,
  SubjectLock,
  TypedIdOverlapCheck,
} from "./types.js";
import { SCHEMA_VERSION, TOOL_VERSION } from "./types.js";
import { canonicalJson, compareCodeUnits, isJsonObject, parseStrictJson, validatePointer } from "./json.js";
import {
  approvalSigningPayload,
  attestationSigningPayload,
  claimSigningPayload,
  computeApprovalDigest,
  computeAttestationDigest,
  computeClaimKey,
  computeFindingFingerprint,
  computeProtectedDigest,
  computeScopeLockDigest,
  computeSubjectDigest,
} from "./protocol.js";
import { isCanonicalEd25519Signature, keyIdForPublicKey, verifyPayload, type CryptoContractError } from "./crypto.js";
import type { KeyObject } from "node:crypto";

export const INPUT_BYTE_LIMITS = {
  manifest: 512 * 1024,
  subjectLock: 512 * 1024,
  scopeLock: 1024 * 1024,
  baseline: 8 * 1024 * 1024,
  waivers: 8 * 1024 * 1024,
  approval: 256 * 1024,
  report: 32 * 1024 * 1024,
  attestation: 128 * 1024,
  stateConfig: 64 * 1024,
  claim: 1024 * 1024,
  pem: 64 * 1024,
} as const;

export const HARD_MAXIMA: Limits = {
  maxFiles: 128,
  maxRecordsPerFile: 250_000,
  maxLineBytes: 1_048_576,
  maxTotalBytes: 256 * 1024 * 1024,
  maxProjectedBytes: 64 * 1024 * 1024,
  maxProjectionWorkBytes: 128 * 1024 * 1024,
  maxComparisonWorkBytes: 128 * 1024 * 1024,
  maxCandidates: 2_000_000,
  maxFindings: 25_000,
  maxEvidenceBytes: 16 * 1024 * 1024,
};
export const MAX_APPROVAL_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;

export class ContractError extends Error {
  constructor(readonly code: string) { super(code); this.name = "ContractError"; }
}

function object(value: unknown, code: string): Record<string, unknown> {
  if (!isJsonObject(value)) throw new ContractError(code);
  return value;
}
function exactKeys(value: Record<string, unknown>, allowed: readonly string[], code: string): void {
  const actual = Object.keys(value).sort(compareCodeUnits);
  const expected = [...allowed].sort(compareCodeUnits);
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) throw new ContractError(code);
}
function string(value: unknown, code: string, maximum = 256): string {
  if (typeof value !== "string" || value.length === 0 || value.length > maximum) throw new ContractError(code);
  return value;
}
function identifier(value: unknown, code: string): string {
  const result = string(value, code, 64);
  if (!/^[a-z][a-z0-9-]*$/.test(result)) throw new ContractError(code);
  return result;
}
function opaque(value: unknown, code: string): string {
  const result = string(value, code, 160);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(result)) throw new ContractError(code);
  return result;
}
function randomOpaque(value: unknown, code: string): string {
  const result = opaque(value, code);
  if (result.length < 20) throw new ContractError(code);
  return result;
}
function digest(value: unknown, code: string): Digest {
  if (typeof value !== "string" || !/^sha256:[a-f0-9]{64}$/.test(value)) throw new ContractError(code);
  return value as Digest;
}
function fingerprint(value: unknown, code: string): FindingFingerprint {
  if (typeof value !== "string" || !/^hwf2-[a-f0-9]{64}$/.test(value)) throw new ContractError(code);
  return value as FindingFingerprint;
}
function integer(value: unknown, minimum: number, maximum: number, code: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) throw new ContractError(code);
  return value as number;
}
function bool(value: unknown, code: string): boolean {
  if (typeof value !== "boolean") throw new ContractError(code);
  return value;
}
function timestamp(value: unknown, code: string): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) throw new ContractError(code);
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString() !== value) throw new ContractError(code);
  return value;
}
function pointer(value: unknown, code: string): string {
  if (typeof value !== "string" || value.length > 512 || !validatePointer(value)) throw new ContractError(code);
  return value;
}
function pointerArray(value: unknown, code: string): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > 32) throw new ContractError(code);
  const result = value.map((entry) => pointer(entry, code));
  if (new Set(result).size !== result.length) throw new ContractError(code);
  return result;
}
function signature(value: unknown, code: string): string {
  if (!isCanonicalEd25519Signature(value)) throw new ContractError(code);
  return value;
}

function parseArtifact(value: unknown): ArtifactSpec {
  const item = object(value, "invalid-artifact");
  exactKeys(item, ["id", "role", "path", "format"], "invalid-artifact-properties");
  const artifactPath = string(item.path, "invalid-artifact-path", 512);
  if (path.isAbsolute(artifactPath) || /^[A-Za-z]:\//.test(artifactPath) || artifactPath.includes("\\") || !artifactPath.endsWith(".jsonl") || artifactPath.split("/").some((part) => part === "" || part === "." || part === "..")) throw new ContractError("invalid-artifact-path");
  if (item.role !== "exposure" && item.role !== "protected") throw new ContractError("invalid-artifact-role");
  if (item.format !== "jsonl") throw new ContractError("invalid-artifact-format");
  return { id: identifier(item.id, "invalid-artifact-id"), role: item.role, path: artifactPath, format: "jsonl" };
}

function parseCheck(value: unknown): CheckSpec {
  const item = object(value, "invalid-check");
  const id = identifier(item.id, "invalid-check-id");
  if (item.kind === "exact-projection") {
    exactKeys(item, ["id", "kind", "exposurePointers", "protectedPointers"], "invalid-exact-check-properties");
    const exposurePointers = pointerArray(item.exposurePointers, "invalid-exact-exposure-pointers");
    const protectedPointers = pointerArray(item.protectedPointers, "invalid-exact-protected-pointers");
    if (exposurePointers.length !== protectedPointers.length) throw new ContractError("projection-arity-mismatch");
    return { id, kind: item.kind, exposurePointers, protectedPointers } satisfies ExactProjectionCheck;
  }
  if (item.kind === "normalized-overlap") {
    exactKeys(item, ["id", "kind", "version", "exposurePointers", "protectedPointers"], "invalid-normalized-check-properties");
    if (item.version !== "text-v1") throw new ContractError("unsupported-normalization-version");
    const exposurePointers = pointerArray(item.exposurePointers, "invalid-normalized-exposure-pointers");
    const protectedPointers = pointerArray(item.protectedPointers, "invalid-normalized-protected-pointers");
    if (exposurePointers.length !== protectedPointers.length) throw new ContractError("projection-arity-mismatch");
    return { id, kind: item.kind, version: "text-v1", exposurePointers, protectedPointers } satisfies NormalizedOverlapCheck;
  }
  if (item.kind === "typed-id-overlap") {
    exactKeys(item, ["id", "kind", "valueType", "exposurePointer", "protectedPointer"], "invalid-typed-check-properties");
    if (item.valueType !== "string" && item.valueType !== "integer") throw new ContractError("invalid-id-value-type");
    return { id, kind: item.kind, valueType: item.valueType, exposurePointer: pointer(item.exposurePointer, "invalid-id-exposure-pointer"), protectedPointer: pointer(item.protectedPointer, "invalid-id-protected-pointer") } satisfies TypedIdOverlapCheck;
  }
  if (item.kind === "answer-leakage") {
    exactKeys(item, ["id", "kind", "version", "exposureFieldPointer", "protectedTargetPointer"], "invalid-answer-check-properties");
    if (item.version !== "text-v1") throw new ContractError("unsupported-normalization-version");
    return { id, kind: item.kind, version: "text-v1", exposureFieldPointer: pointer(item.exposureFieldPointer, "invalid-answer-exposure-pointer"), protectedTargetPointer: pointer(item.protectedTargetPointer, "invalid-answer-protected-pointer") } satisfies AnswerLeakageCheck;
  }
  if (item.kind === "near-match") {
    exactKeys(item, ["id", "kind", "version", "thresholdPermille", "minimumNormalizedLength", "exposurePointer", "protectedPointer"], "invalid-near-check-properties");
    if (item.version !== "dice-bigram-v1") throw new ContractError("unsupported-near-version");
    return { id, kind: item.kind, version: "dice-bigram-v1", thresholdPermille: integer(item.thresholdPermille, 1, 999, "invalid-near-threshold"), minimumNormalizedLength: integer(item.minimumNormalizedLength, 2, 10_000, "invalid-near-length"), exposurePointer: pointer(item.exposurePointer, "invalid-near-exposure-pointer"), protectedPointer: pointer(item.protectedPointer, "invalid-near-protected-pointer") } satisfies NearMatchCheck;
  }
  throw new ContractError("unsupported-check-kind");
}

function parseEdge(value: unknown): EdgeSpec {
  const item = object(value, "invalid-edge");
  exactKeys(item, ["id", "from", "to", "checks"], "invalid-edge-properties");
  if (!Array.isArray(item.checks) || item.checks.length === 0 || item.checks.length > 64) throw new ContractError("invalid-edge-checks");
  const checks = item.checks.map(parseCheck);
  if (new Set(checks.map((check) => check.id)).size !== checks.length) throw new ContractError("duplicate-check-id");
  return { id: identifier(item.id, "invalid-edge-id"), from: identifier(item.from, "invalid-edge-from"), to: identifier(item.to, "invalid-edge-to"), checks };
}

function parseLimits(value: unknown): Limits {
  const item = object(value, "invalid-limits");
  exactKeys(item, ["maxFiles", "maxRecordsPerFile", "maxLineBytes", "maxTotalBytes", "maxProjectedBytes", "maxProjectionWorkBytes", "maxComparisonWorkBytes", "maxCandidates", "maxFindings", "maxEvidenceBytes"], "invalid-limit-properties");
  return {
    maxFiles: integer(item.maxFiles, 2, HARD_MAXIMA.maxFiles, "invalid-max-files"),
    maxRecordsPerFile: integer(item.maxRecordsPerFile, 1, HARD_MAXIMA.maxRecordsPerFile, "invalid-max-records"),
    maxLineBytes: integer(item.maxLineBytes, 64, HARD_MAXIMA.maxLineBytes, "invalid-max-line-bytes"),
    maxTotalBytes: integer(item.maxTotalBytes, 128, HARD_MAXIMA.maxTotalBytes, "invalid-max-total-bytes"),
    maxProjectedBytes: integer(item.maxProjectedBytes, 1, HARD_MAXIMA.maxProjectedBytes, "invalid-max-projected-bytes"),
    maxProjectionWorkBytes: integer(item.maxProjectionWorkBytes, 1, HARD_MAXIMA.maxProjectionWorkBytes, "invalid-max-projection-work-bytes"),
    maxComparisonWorkBytes: integer(item.maxComparisonWorkBytes, 1, HARD_MAXIMA.maxComparisonWorkBytes, "invalid-max-comparison-work-bytes"),
    maxCandidates: integer(item.maxCandidates, 1, HARD_MAXIMA.maxCandidates, "invalid-max-candidates"),
    maxFindings: integer(item.maxFindings, 1, HARD_MAXIMA.maxFindings, "invalid-max-findings"),
    maxEvidenceBytes: integer(item.maxEvidenceBytes, 1, HARD_MAXIMA.maxEvidenceBytes, "invalid-max-evidence-bytes"),
  };
}

export function parseJsonText(text: string, code: string): unknown {
  try { return parseStrictJson(text, { maxDepth: 128, maxNodes: Math.max(16, Math.min(1_000_000, text.length + 1)) }); } catch { throw new ContractError(code); }
}

export function parseManifest(value: unknown): Manifest {
  const item = object(value, "manifest-not-object");
  exactKeys(item, ["kind", "schemaVersion", "artifacts", "edges", "limits"], "invalid-manifest-properties");
  if (item.kind !== "holdout-witness-manifest" || item.schemaVersion !== SCHEMA_VERSION || !Array.isArray(item.artifacts) || !Array.isArray(item.edges)) throw new ContractError("unsupported-manifest-version");
  if (item.artifacts.length < 2 || item.artifacts.length > HARD_MAXIMA.maxFiles || item.edges.length === 0 || item.edges.length > 512) throw new ContractError("invalid-manifest-size");
  const artifacts = item.artifacts.map(parseArtifact);
  const edges = item.edges.map(parseEdge);
  const limits = parseLimits(item.limits);
  if (artifacts.length > limits.maxFiles || new Set(artifacts.map((artifact) => artifact.id)).size !== artifacts.length || new Set(edges.map((edge) => edge.id)).size !== edges.length) throw new ContractError("duplicate-or-excess-manifest-entry");
  const byId = new Map(artifacts.map((artifact) => [artifact.id, artifact]));
  const used = new Set<string>();
  for (const edge of edges) {
    const from = byId.get(edge.from); const to = byId.get(edge.to);
    if (from?.role !== "exposure" || to?.role !== "protected") throw new ContractError("invalid-edge-direction");
    used.add(edge.from); used.add(edge.to);
  }
  if (used.size !== artifacts.length) throw new ContractError("unreferenced-artifact");
  return { kind: "holdout-witness-manifest", schemaVersion: SCHEMA_VERSION, artifacts, edges, limits };
}

function parseSnapshots(value: unknown, code: string): ArtifactSnapshot[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > HARD_MAXIMA.maxFiles) throw new ContractError(code);
  const result = value.map((entry) => {
    const item = object(entry, code);
    exactKeys(item, ["artifactId", "digest", "bytes", "records"], `${code}-properties`);
    return { artifactId: identifier(item.artifactId, `${code}-id`), digest: digest(item.digest, `${code}-digest`), bytes: integer(item.bytes, 0, HARD_MAXIMA.maxTotalBytes, `${code}-bytes`), records: integer(item.records, 0, HARD_MAXIMA.maxRecordsPerFile, `${code}-records`) };
  });
  result.sort((left, right) => compareCodeUnits(left.artifactId, right.artifactId));
  if (new Set(result.map((entry) => entry.artifactId)).size !== result.length) throw new ContractError(`${code}-duplicate`);
  return result;
}

export function parseSubjectLock(value: unknown): SubjectLock {
  const item = object(value, "invalid-subject-lock");
  exactKeys(item, ["kind", "schemaVersion", "sensitivity", "subjectId", "policyDigest", "subjectDigest", "artifacts"], "invalid-subject-lock-properties");
  if (item.kind !== "holdout-witness-subject-lock" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-subject-lock") throw new ContractError("invalid-subject-lock");
  const subjectId = opaque(item.subjectId, "invalid-subject-id");
  const artifacts = parseSnapshots(item.artifacts, "invalid-subject-artifact");
  const subjectDigest = digest(item.subjectDigest, "invalid-subject-digest");
  if (subjectDigest !== computeSubjectDigest(subjectId, artifacts)) throw new ContractError("invalid-subject-digest");
  return { kind: "holdout-witness-subject-lock", schemaVersion: SCHEMA_VERSION, sensitivity: "private-subject-lock", subjectId, policyDigest: digest(item.policyDigest, "invalid-subject-policy-digest"), subjectDigest, artifacts };
}

export function parseScopeLock(value: unknown): ScopeLock {
  const item = object(value, "invalid-scope-lock");
  exactKeys(item, ["kind", "schemaVersion", "sensitivity", "subjectId", "policyDigest", "subjectDigest", "protectedDigest", "scopeLockDigest", "exposureArtifacts", "protectedArtifacts"], "invalid-scope-lock-properties");
  if (item.kind !== "holdout-witness-scope-lock" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-scope-lock") throw new ContractError("invalid-scope-lock");
  const parsed = {
    subjectId: opaque(item.subjectId, "invalid-scope-subject-id"),
    policyDigest: digest(item.policyDigest, "invalid-scope-policy-digest"),
    subjectDigest: digest(item.subjectDigest, "invalid-scope-subject-digest"),
    protectedDigest: digest(item.protectedDigest, "invalid-scope-protected-digest"),
    exposureArtifacts: parseSnapshots(item.exposureArtifacts, "invalid-scope-exposure-artifact"),
    protectedArtifacts: parseSnapshots(item.protectedArtifacts, "invalid-scope-protected-artifact"),
  };
  if (parsed.subjectDigest !== computeSubjectDigest(parsed.subjectId, parsed.exposureArtifacts) || parsed.protectedDigest !== computeProtectedDigest(parsed.protectedArtifacts)) throw new ContractError("invalid-scope-artifact-digest");
  const scopeLockDigest = digest(item.scopeLockDigest, "invalid-scope-lock-digest");
  if (scopeLockDigest !== computeScopeLockDigest(parsed)) throw new ContractError("invalid-scope-lock-digest");
  return { kind: "holdout-witness-scope-lock", schemaVersion: SCHEMA_VERSION, sensitivity: "private-scope-lock", ...parsed, scopeLockDigest };
}

function parseIdentity(value: unknown, role: SigningIdentity["role"], code: string): SigningIdentity {
  const item = object(value, code);
  exactKeys(item, ["keyId", "role", "algorithm"], `${code}-properties`);
  if (item.role !== role || item.algorithm !== "Ed25519" || typeof item.keyId !== "string" || !/^hwk1-[a-f0-9]{64}$/.test(item.keyId)) throw new ContractError(code);
  return { keyId: item.keyId as SigningIdentity["keyId"], role, algorithm: "Ed25519" };
}

export function parseApproval(value: unknown): AttestationApproval {
  const item = object(value, "invalid-approval");
  exactKeys(item, ["kind", "schemaVersion", "tool", "approvalId", "subjectId", "policyDigest", "subjectDigest", "protectedDigest", "scopeLockDigest", "claimNamespaceId", "publicScopeRef", "publicApprovalRef", "approvedAt", "expiresAt", "nonAdaptiveDeclared", "publishBothOutcomes", "signer", "signature"], "invalid-approval-properties");
  if (item.kind !== "holdout-witness-attestation-approval" || item.schemaVersion !== SCHEMA_VERSION || item.nonAdaptiveDeclared !== true || item.publishBothOutcomes !== true) throw new ContractError("invalid-approval");
  const tool = object(item.tool, "invalid-approval-tool"); exactKeys(tool, ["name", "version"], "invalid-approval-tool-properties");
  if (tool.name !== "Holdout Witness" || tool.version !== TOOL_VERSION) throw new ContractError("invalid-approval-tool");
  const approvedAt = timestamp(item.approvedAt, "invalid-approved-at"); const expiresAt = timestamp(item.expiresAt, "invalid-expires-at");
  const lifetime = Date.parse(expiresAt) - Date.parse(approvedAt);
  if (lifetime <= 0 || lifetime > MAX_APPROVAL_LIFETIME_MS) throw new ContractError("invalid-approval-window");
  return {
    kind: "holdout-witness-attestation-approval", schemaVersion: SCHEMA_VERSION, tool: { name: "Holdout Witness", version: TOOL_VERSION },
    approvalId: opaque(item.approvalId, "invalid-approval-id"), subjectId: opaque(item.subjectId, "invalid-approval-subject-id"),
    policyDigest: digest(item.policyDigest, "invalid-approval-policy-digest"), subjectDigest: digest(item.subjectDigest, "invalid-approval-subject-digest"), protectedDigest: digest(item.protectedDigest, "invalid-approval-protected-digest"), scopeLockDigest: digest(item.scopeLockDigest, "invalid-approval-scope-lock-digest"),
    claimNamespaceId: opaque(item.claimNamespaceId, "invalid-claim-namespace"), publicScopeRef: randomOpaque(item.publicScopeRef, "invalid-public-scope-ref"), publicApprovalRef: randomOpaque(item.publicApprovalRef, "invalid-public-approval-ref"),
    approvedAt, expiresAt, nonAdaptiveDeclared: true, publishBothOutcomes: true,
    signer: parseIdentity(item.signer, "approval-authority", "invalid-approval-signer") as AttestationApproval["signer"], signature: signature(item.signature, "invalid-approval-signature"),
  };
}

export function verifyApproval(approval: AttestationApproval, trustedPublicKey: KeyObject): void {
  if (approval.signer.keyId !== keyIdForPublicKey(trustedPublicKey)) throw new ContractError("approval-key-id-mismatch");
  const { signature: _signature, ...unsigned } = approval;
  if (!verifyPayload(trustedPublicKey, "holdout-witness/approval-signature/v2", approvalSigningPayload(unsigned), approval.signature)) throw new ContractError("invalid-approval-signature");
}

export function parseControlledAttestation(value: unknown): ControlledAttestation {
  const item = object(value, "invalid-controlled-attestation");
  exactKeys(item, ["kind", "schemaVersion", "tool", "publishedAt", "publicScopeRef", "publicApprovalRef", "verdict", "controls", "issuer", "signature"], "invalid-controlled-attestation-properties");
  if (item.kind !== "holdout-witness-controlled-attestation" || item.schemaVersion !== SCHEMA_VERSION || (item.verdict !== "pass" && item.verdict !== "fail")) throw new ContractError("invalid-controlled-attestation");
  const tool = object(item.tool, "invalid-attestation-tool"); exactKeys(tool, ["name", "version"], "invalid-attestation-tool-properties");
  if (tool.name !== "Holdout Witness" || tool.version !== TOOL_VERSION) throw new ContractError("invalid-attestation-tool");
  const controls = object(item.controls, "invalid-attestation-controls"); exactKeys(controls, ["independentRescan", "baselineFree", "waiverFree", "privateEvidence", "namespaceClaimed"], "invalid-attestation-control-properties");
  if (Object.values(controls).some((value) => value !== true)) throw new ContractError("invalid-attestation-controls");
  return {
    kind: "holdout-witness-controlled-attestation", schemaVersion: SCHEMA_VERSION, tool: { name: "Holdout Witness", version: TOOL_VERSION }, publishedAt: timestamp(item.publishedAt, "invalid-attestation-published-at"),
    publicScopeRef: randomOpaque(item.publicScopeRef, "invalid-attestation-public-scope-ref"), publicApprovalRef: randomOpaque(item.publicApprovalRef, "invalid-attestation-public-approval-ref"), verdict: item.verdict,
    controls: { independentRescan: true, baselineFree: true, waiverFree: true, privateEvidence: true, namespaceClaimed: true },
    issuer: parseIdentity(item.issuer, "witness-issuer", "invalid-attestation-issuer") as ControlledAttestation["issuer"], signature: signature(item.signature, "invalid-attestation-signature"),
  };
}

export function verifyControlledAttestationValue(attestation: ControlledAttestation, trustedPublicKey: KeyObject): void {
  if (attestation.issuer.keyId !== keyIdForPublicKey(trustedPublicKey)) throw new ContractError("attestation-key-id-mismatch");
  const { signature: _signature, ...unsigned } = attestation;
  if (!verifyPayload(trustedPublicKey, "holdout-witness/attestation-signature/v2", attestationSigningPayload(unsigned), attestation.signature)) throw new ContractError("invalid-attestation-signature");
}

export function parseStateConfig(value: unknown): StateConfig {
  const item = object(value, "invalid-state-config");
  exactKeys(item, ["kind", "schemaVersion", "sensitivity", "claimNamespaceId", "witnessKeyId"], "invalid-state-config-properties");
  if (item.kind !== "holdout-witness-state-config" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-state-config" || typeof item.witnessKeyId !== "string" || !/^hwk1-[a-f0-9]{64}$/.test(item.witnessKeyId)) throw new ContractError("invalid-state-config");
  return { kind: "holdout-witness-state-config", schemaVersion: SCHEMA_VERSION, sensitivity: "private-state-config", claimNamespaceId: opaque(item.claimNamespaceId, "invalid-state-namespace"), witnessKeyId: item.witnessKeyId as StateConfig["witnessKeyId"] };
}

export function parsePublicationClaim(value: unknown): PublicationClaim {
  const item = object(value, "invalid-publication-claim");
  exactKeys(item, ["kind", "schemaVersion", "sensitivity", "claimKey", "claimNamespaceId", "approvalDigest", "subjectId", "policyDigest", "subjectDigest", "protectedDigest", "scopeLockDigest", "publicScopeRef", "publicApprovalRef", "witnessKeyId", "attestationDigest", "attestation", "issuer", "signature"], "invalid-publication-claim-properties");
  if (item.kind !== "holdout-witness-publication-claim" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-publication-claim" || typeof item.witnessKeyId !== "string" || !/^hwk1-[a-f0-9]{64}$/.test(item.witnessKeyId)) throw new ContractError("invalid-publication-claim");
  const attestation = parseControlledAttestation(item.attestation);
  const claim: PublicationClaim = {
    kind: "holdout-witness-publication-claim", schemaVersion: SCHEMA_VERSION, sensitivity: "private-publication-claim",
    claimKey: digest(item.claimKey, "invalid-claim-key"), claimNamespaceId: opaque(item.claimNamespaceId, "invalid-claim-namespace"), approvalDigest: digest(item.approvalDigest, "invalid-claim-approval-digest"),
    subjectId: opaque(item.subjectId, "invalid-claim-subject-id"), policyDigest: digest(item.policyDigest, "invalid-claim-policy-digest"), subjectDigest: digest(item.subjectDigest, "invalid-claim-subject-digest"), protectedDigest: digest(item.protectedDigest, "invalid-claim-protected-digest"), scopeLockDigest: digest(item.scopeLockDigest, "invalid-claim-scope-lock-digest"),
    publicScopeRef: randomOpaque(item.publicScopeRef, "invalid-claim-public-scope-ref"), publicApprovalRef: randomOpaque(item.publicApprovalRef, "invalid-claim-public-approval-ref"), witnessKeyId: item.witnessKeyId as PublicationClaim["witnessKeyId"],
    attestationDigest: digest(item.attestationDigest, "invalid-claim-attestation-digest"), attestation, issuer: parseIdentity(item.issuer, "witness-issuer", "invalid-claim-issuer") as PublicationClaim["issuer"], signature: signature(item.signature, "invalid-claim-signature"),
  };
  if (claim.claimKey !== computeClaimKey(claim.claimNamespaceId, claim.approvalDigest) || claim.attestationDigest !== computeAttestationDigest(attestation) || claim.publicScopeRef !== attestation.publicScopeRef || claim.publicApprovalRef !== attestation.publicApprovalRef || claim.witnessKeyId !== attestation.issuer.keyId || claim.issuer.keyId !== claim.witnessKeyId) throw new ContractError("invalid-publication-claim-binding");
  return claim;
}

export function verifyPublicationClaim(claim: PublicationClaim, trustedPublicKey: KeyObject): void {
  verifyControlledAttestationValue(claim.attestation, trustedPublicKey);
  if (claim.witnessKeyId !== keyIdForPublicKey(trustedPublicKey)) throw new ContractError("claim-key-id-mismatch");
  const { signature: _signature, ...unsigned } = claim;
  if (!verifyPayload(trustedPublicKey, "holdout-witness/claim-signature/v2", claimSigningPayload(unsigned), claim.signature)) throw new ContractError("invalid-claim-signature");
}

function parseCoordinates(value: unknown, code: string): PrivateFinding["exposure"] {
  const item = object(value, code); exactKeys(item, ["artifactId", "recordOrdinal", "pointers"], `${code}-properties`);
  return { artifactId: identifier(item.artifactId, `${code}-artifact`), recordOrdinal: integer(item.recordOrdinal, 1, HARD_MAXIMA.maxRecordsPerFile, `${code}-ordinal`), pointers: pointerArray(item.pointers, `${code}-pointers`) };
}
const rules: Record<FindingRule, { severity: "blocking" | "advisory"; approximate: boolean; similarity: boolean }> = {
  "exact-projection-overlap": { severity: "blocking", approximate: false, similarity: false },
  "normalized-overlap-v1": { severity: "blocking", approximate: false, similarity: false },
  "typed-id-overlap": { severity: "blocking", approximate: false, similarity: false },
  "protected-target-in-exposure-field": { severity: "blocking", approximate: false, similarity: false },
  "near-match-advisory-v1": { severity: "advisory", approximate: true, similarity: true },
};

export function parsePrivateReport(value: unknown): PrivateForensicReport {
  const item = object(value, "invalid-private-report");
  exactKeys(item, ["kind", "schemaVersion", "sensitivity", "tool", "scanStartedAt", "scanFinishedAt", "scope", "completion", "outcome", "exitCode", "coverage", "resources", "baseline", "waivers", "decision", "incompleteReasons", "findings"], "invalid-private-report-properties");
  if (item.kind !== "holdout-witness-private-forensic-report" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-forensic" || !Array.isArray(item.findings) || !Array.isArray(item.incompleteReasons)) throw new ContractError("invalid-private-report");
  const tool = object(item.tool, "invalid-report-tool"); exactKeys(tool, ["name", "version"], "invalid-report-tool-properties"); if (tool.name !== "Holdout Witness" || tool.version !== TOOL_VERSION) throw new ContractError("invalid-report-tool");
  const scanStartedAt = timestamp(item.scanStartedAt, "invalid-scan-start"); const scanFinishedAt = timestamp(item.scanFinishedAt, "invalid-scan-finish"); if (scanStartedAt > scanFinishedAt) throw new ContractError("clock-rollback-detected");
  const scope = object(item.scope, "invalid-report-scope"); exactKeys(scope, ["policyDigest", "subjectDigest", "protectedDigest", "scopeLockDigest", "subjectId", "frozen"], "invalid-report-scope-properties");
  const parsedScope = {
    policyDigest: digest(scope.policyDigest, "invalid-report-policy-digest"),
    subjectDigest: digest(scope.subjectDigest, "invalid-report-subject-digest"),
    protectedDigest: digest(scope.protectedDigest, "invalid-report-protected-digest"),
    scopeLockDigest: digest(scope.scopeLockDigest, "invalid-report-scope-lock-digest"),
    subjectId: scope.subjectId === null ? null : opaque(scope.subjectId, "invalid-report-subject-id"),
    frozen: bool(scope.frozen, "invalid-report-frozen"),
  };
  const coverage = object(item.coverage, "invalid-report-coverage"); exactKeys(coverage, ["artifactsDeclared", "artifactsRead", "recordsRead", "eligibleCandidates", "candidatesEvaluated"], "invalid-report-coverage-properties");
  const resources = object(item.resources, "invalid-report-resources"); exactKeys(resources, ["bytesRead", "projectedBytes", "projectionWorkBytes", "comparisonWorkBytes", "evidenceBytes", "limits"], "invalid-report-resources-properties");
  const baseline = object(item.baseline, "invalid-report-baseline"); exactKeys(baseline, ["used", "matchingScope", "new", "unchanged", "resolved"], "invalid-report-baseline-properties");
  const waivers = object(item.waivers, "invalid-report-waivers"); exactKeys(waivers, ["used", "applied", "expired", "unused"], "invalid-report-waivers-properties");
  const decision = object(item.decision, "invalid-report-decision"); exactKeys(decision, ["blockingFindings", "advisoryFindings", "baselineIndependent", "authoritativeFindings", "attestationEligible"], "invalid-report-decision-properties");
  const findings = item.findings.map((entry) => {
    const finding = object(entry, "invalid-finding"); exactKeys(finding, ["fingerprint", "ruleId", "edgeId", "checkId", "severity", "approximate", "exposure", "protected", "baselineStatus", "waived", "evidence"], "invalid-finding-properties");
    if (typeof finding.ruleId !== "string" || !(finding.ruleId in rules)) throw new ContractError("invalid-finding-rule");
    const rule = rules[finding.ruleId as FindingRule];
    if (finding.severity !== rule.severity || finding.approximate !== rule.approximate || (finding.baselineStatus !== "new" && finding.baselineStatus !== "unchanged")) throw new ContractError("invalid-finding-semantics");
    const evidence = object(finding.evidence, "invalid-finding-evidence"); exactKeys(evidence, ["exposureProjection", "protectedProjection", "similarityPermille"], "invalid-finding-evidence-properties");
    if (!Array.isArray(evidence.exposureProjection) || !Array.isArray(evidence.protectedProjection)) throw new ContractError("invalid-finding-projection");
    if (rule.similarity ? !Number.isSafeInteger(evidence.similarityPermille) || (evidence.similarityPermille as number) < 0 || (evidence.similarityPermille as number) > 1000 : evidence.similarityPermille !== null) throw new ContractError("invalid-finding-similarity");
    const parsed: PrivateFinding = { fingerprint: fingerprint(finding.fingerprint, "invalid-finding-fingerprint"), ruleId: finding.ruleId as FindingRule, edgeId: identifier(finding.edgeId, "invalid-finding-edge"), checkId: identifier(finding.checkId, "invalid-finding-check"), severity: rule.severity, approximate: rule.approximate, exposure: parseCoordinates(finding.exposure, "invalid-finding-exposure"), protected: parseCoordinates(finding.protected, "invalid-finding-protected"), baselineStatus: finding.baselineStatus, waived: bool(finding.waived, "invalid-finding-waived"), evidence: { exposureProjection: evidence.exposureProjection as never[], protectedProjection: evidence.protectedProjection as never[], similarityPermille: evidence.similarityPermille as number | null } };
    const recomputed = computeFindingFingerprint({ subjectId: parsedScope.subjectId, policyDigest: parsedScope.policyDigest, subjectDigest: parsedScope.subjectDigest, protectedDigest: parsedScope.protectedDigest, scopeLockDigest: parsedScope.scopeLockDigest, ruleId: parsed.ruleId, edgeId: parsed.edgeId, checkId: parsed.checkId, exposureArtifactId: parsed.exposure.artifactId, exposureOrdinal: parsed.exposure.recordOrdinal, exposurePointers: parsed.exposure.pointers, protectedArtifactId: parsed.protected.artifactId, protectedOrdinal: parsed.protected.recordOrdinal, protectedPointers: parsed.protected.pointers, exposureProjection: parsed.evidence.exposureProjection, protectedProjection: parsed.evidence.protectedProjection, similarityPermille: parsed.evidence.similarityPermille });
    if (parsed.fingerprint !== recomputed) throw new ContractError("invalid-finding-fingerprint-binding");
    return parsed;
  });
  const sorted = [...findings].sort((left, right) => compareCodeUnits(left.fingerprint, right.fingerprint));
  if (new Set(findings.map((finding) => finding.fingerprint)).size !== findings.length || sorted.some((finding, index) => finding.fingerprint !== findings[index]?.fingerprint)) throw new ContractError("unsorted-or-duplicate-finding");
  const completion = item.completion; const outcome = item.outcome; const exitCode = item.exitCode;
  if (completion !== "complete" && completion !== "incomplete") throw new ContractError("invalid-report-completion");
  if ((completion === "incomplete" && (outcome !== "incomplete" || exitCode !== 3)) || (completion === "complete" && !((outcome === "pass" && exitCode === 0) || (outcome === "fail" && exitCode === 1)))) throw new ContractError("invalid-report-outcome");
  if (parsedScope.frozen !== (parsedScope.subjectId !== null)) throw new ContractError("invalid-report-scope-invariants");
  const parsedCoverage = { artifactsDeclared: integer(coverage.artifactsDeclared, 0, HARD_MAXIMA.maxFiles, "invalid-coverage-declared"), artifactsRead: integer(coverage.artifactsRead, 0, HARD_MAXIMA.maxFiles, "invalid-coverage-read"), recordsRead: integer(coverage.recordsRead, 0, HARD_MAXIMA.maxRecordsPerFile * HARD_MAXIMA.maxFiles, "invalid-coverage-records"), eligibleCandidates: integer(coverage.eligibleCandidates, 0, HARD_MAXIMA.maxCandidates, "invalid-coverage-eligible"), candidatesEvaluated: integer(coverage.candidatesEvaluated, 0, HARD_MAXIMA.maxCandidates, "invalid-coverage-evaluated") };
  if (parsedCoverage.artifactsRead > parsedCoverage.artifactsDeclared || parsedCoverage.candidatesEvaluated > parsedCoverage.eligibleCandidates || (completion === "complete" && (parsedCoverage.artifactsRead !== parsedCoverage.artifactsDeclared || parsedCoverage.eligibleCandidates === 0 || parsedCoverage.candidatesEvaluated !== parsedCoverage.eligibleCandidates)) || (completion === "incomplete" && parsedCoverage.candidatesEvaluated !== 0)) throw new ContractError("invalid-report-coverage-invariants");
  const parsedLimits = parseLimits(resources.limits);
  const parsedResources = { bytesRead: integer(resources.bytesRead, 0, HARD_MAXIMA.maxTotalBytes, "invalid-resource-bytes"), projectedBytes: integer(resources.projectedBytes, 0, HARD_MAXIMA.maxProjectedBytes, "invalid-resource-projected"), projectionWorkBytes: integer(resources.projectionWorkBytes, 0, HARD_MAXIMA.maxProjectionWorkBytes, "invalid-resource-projection-work"), comparisonWorkBytes: integer(resources.comparisonWorkBytes, 0, HARD_MAXIMA.maxComparisonWorkBytes, "invalid-resource-comparison-work"), evidenceBytes: integer(resources.evidenceBytes, 0, HARD_MAXIMA.maxEvidenceBytes, "invalid-resource-evidence"), limits: parsedLimits };
  if (parsedResources.bytesRead > parsedLimits.maxTotalBytes || parsedResources.projectedBytes > parsedLimits.maxProjectedBytes || parsedResources.projectionWorkBytes > parsedLimits.maxProjectionWorkBytes || parsedResources.comparisonWorkBytes > parsedLimits.maxComparisonWorkBytes || parsedResources.evidenceBytes > parsedLimits.maxEvidenceBytes || parsedCoverage.eligibleCandidates > parsedLimits.maxCandidates || parsedCoverage.candidatesEvaluated > parsedLimits.maxCandidates) throw new ContractError("invalid-report-resource-invariants");
  const blocking = findings.filter((finding) => finding.severity === "blocking" && !finding.waived).length; const advisory = findings.filter((finding) => finding.severity === "advisory").length;
  if (decision.baselineIndependent !== true || decision.blockingFindings !== blocking || decision.advisoryFindings !== advisory || decision.authoritativeFindings !== (completion === "complete") || (outcome === "pass") !== (completion === "complete" && blocking === 0) || (outcome === "fail") !== (completion === "complete" && blocking > 0)) throw new ContractError("invalid-report-decision-invariants");
  const parsedBaseline = { used: bool(baseline.used, "invalid-baseline-used"), matchingScope: bool(baseline.matchingScope, "invalid-baseline-scope"), new: integer(baseline.new, 0, HARD_MAXIMA.maxFindings, "invalid-baseline-new"), unchanged: integer(baseline.unchanged, 0, HARD_MAXIMA.maxFindings, "invalid-baseline-unchanged"), resolved: integer(baseline.resolved, 0, HARD_MAXIMA.maxFindings, "invalid-baseline-resolved") };
  const parsedWaivers = { used: bool(waivers.used, "invalid-waivers-used"), applied: integer(waivers.applied, 0, HARD_MAXIMA.maxFindings, "invalid-waivers-applied"), expired: integer(waivers.expired, 0, HARD_MAXIMA.maxFindings, "invalid-waivers-expired"), unused: integer(waivers.unused, 0, HARD_MAXIMA.maxFindings, "invalid-waivers-unused") };
  const incompleteReasons = item.incompleteReasons.map((entry) => { const reason = object(entry, "invalid-incomplete-reason"); exactKeys(reason, ["code", "artifactId", "recordOrdinal", "pointer"], "invalid-incomplete-reason-properties"); return { code: string(reason.code, "invalid-incomplete-code", 128), artifactId: reason.artifactId === null ? null : identifier(reason.artifactId, "invalid-incomplete-artifact"), recordOrdinal: reason.recordOrdinal === null ? null : integer(reason.recordOrdinal, 1, HARD_MAXIMA.maxRecordsPerFile, "invalid-incomplete-record"), pointer: reason.pointer === null ? null : pointer(reason.pointer, "invalid-incomplete-pointer") }; });
  const attestationEligible = bool(decision.attestationEligible, "invalid-attestation-eligible");
  if ((completion === "complete") !== (incompleteReasons.length === 0)) throw new ContractError("invalid-incomplete-reason-invariants");
  if (completion === "incomplete" && (findings.length > 0 || parsedBaseline.new !== 0 || parsedBaseline.unchanged !== 0 || parsedBaseline.resolved !== 0 || parsedWaivers.applied !== 0 || parsedWaivers.expired !== 0 || parsedWaivers.unused !== 0 || attestationEligible)) throw new ContractError("incomplete-authority-claimed");
  if (completion === "complete" && (parsedBaseline.new !== findings.filter((finding) => finding.baselineStatus === "new").length || parsedBaseline.unchanged !== findings.filter((finding) => finding.baselineStatus === "unchanged").length || parsedBaseline.new + parsedBaseline.unchanged !== findings.length)) throw new ContractError("invalid-baseline-counts");
  if (!parsedBaseline.used && (parsedBaseline.matchingScope || parsedBaseline.unchanged !== 0 || parsedBaseline.resolved !== 0)) throw new ContractError("invalid-baseline-usage");
  if (parsedBaseline.used && !parsedBaseline.matchingScope && completion === "complete") throw new ContractError("invalid-baseline-usage");
  const waivedFindings = findings.filter((finding) => finding.waived).length;
  if ((!parsedWaivers.used && (parsedWaivers.applied !== 0 || parsedWaivers.expired !== 0 || parsedWaivers.unused !== 0 || waivedFindings !== 0)) || parsedWaivers.applied !== waivedFindings || parsedWaivers.applied + parsedWaivers.expired > findings.length) throw new ContractError("invalid-waiver-counts");
  const expectedEvidenceBytes = findings.reduce((total, finding) => total + Buffer.byteLength(canonicalJson(finding.evidence as unknown as JsonValue)), 0);
  if (completion === "complete" && parsedResources.evidenceBytes !== expectedEvidenceBytes) throw new ContractError("invalid-evidence-byte-count");
  const eligibleByState = completion === "complete" && parsedScope.frozen && !parsedBaseline.used && !parsedWaivers.used;
  if (attestationEligible && !eligibleByState) throw new ContractError("invalid-attestation-eligibility");
  return {
    kind: "holdout-witness-private-forensic-report", schemaVersion: SCHEMA_VERSION, sensitivity: "private-forensic", tool: { name: "Holdout Witness", version: TOOL_VERSION }, scanStartedAt, scanFinishedAt,
    scope: parsedScope,
    completion, outcome: outcome as PrivateForensicReport["outcome"], exitCode: exitCode as PrivateForensicReport["exitCode"],
    coverage: parsedCoverage,
    resources: parsedResources,
    baseline: parsedBaseline, waivers: parsedWaivers,
    decision: { blockingFindings: blocking, advisoryFindings: advisory, baselineIndependent: true, authoritativeFindings: completion === "complete", attestationEligible },
    incompleteReasons, findings,
  };
}

export function parsePrivateBaseline(value: unknown): PrivateBaseline {
  const item = object(value, "invalid-baseline"); exactKeys(item, ["kind", "schemaVersion", "sensitivity", "policyDigest", "subjectDigest", "protectedDigest", "scopeLockDigest", "findingFingerprints"], "invalid-baseline-properties");
  if (item.kind !== "holdout-witness-private-baseline" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "private-baseline" || !Array.isArray(item.findingFingerprints)) throw new ContractError("invalid-baseline");
  const fingerprints = item.findingFingerprints.map((value) => fingerprint(value, "invalid-baseline-fingerprint")); const sorted = [...fingerprints].sort(compareCodeUnits);
  if (new Set(fingerprints).size !== fingerprints.length || sorted.some((value, index) => value !== fingerprints[index])) throw new ContractError("invalid-baseline-fingerprint-order");
  return { kind: "holdout-witness-private-baseline", schemaVersion: SCHEMA_VERSION, sensitivity: "private-baseline", policyDigest: digest(item.policyDigest, "invalid-baseline-policy"), subjectDigest: digest(item.subjectDigest, "invalid-baseline-subject"), protectedDigest: digest(item.protectedDigest, "invalid-baseline-protected"), scopeLockDigest: digest(item.scopeLockDigest, "invalid-baseline-scope"), findingFingerprints: fingerprints };
}

export function parsePrivateWaivers(value: unknown): PrivateWaiverSet {
  const item = object(value, "invalid-waivers"); exactKeys(item, ["kind", "schemaVersion", "sensitivity", "waivers"], "invalid-waiver-set-properties");
  if (item.kind !== "holdout-witness-locally-trusted-private-waiver-set" || item.schemaVersion !== SCHEMA_VERSION || item.sensitivity !== "locally-trusted-private-waivers" || !Array.isArray(item.waivers)) throw new ContractError("invalid-waivers");
  const waivers = item.waivers.map((entry) => { const waiver = object(entry, "invalid-waiver"); exactKeys(waiver, ["findingFingerprint", "subjectDigest", "policyDigest", "protectedDigest", "scopeLockDigest", "owner", "reason", "ticket", "createdAt", "expiresAt"], "invalid-waiver-properties"); const createdAt = timestamp(waiver.createdAt, "invalid-waiver-created-at"); const expiresAt = timestamp(waiver.expiresAt, "invalid-waiver-expires-at"); if (createdAt >= expiresAt || Date.parse(expiresAt) - Date.parse(createdAt) > MAX_APPROVAL_LIFETIME_MS) throw new ContractError("invalid-waiver-window"); return { findingFingerprint: fingerprint(waiver.findingFingerprint, "invalid-waiver-fingerprint"), subjectDigest: digest(waiver.subjectDigest, "invalid-waiver-subject"), policyDigest: digest(waiver.policyDigest, "invalid-waiver-policy"), protectedDigest: digest(waiver.protectedDigest, "invalid-waiver-protected"), scopeLockDigest: digest(waiver.scopeLockDigest, "invalid-waiver-scope"), owner: string(waiver.owner, "invalid-waiver-owner"), reason: string(waiver.reason, "invalid-waiver-reason", 1000), ticket: string(waiver.ticket, "invalid-waiver-ticket"), createdAt, expiresAt }; });
  if (new Set(waivers.map((waiver) => waiver.findingFingerprint)).size !== waivers.length) throw new ContractError("duplicate-waiver");
  return { kind: "holdout-witness-locally-trusted-private-waiver-set", schemaVersion: SCHEMA_VERSION, sensitivity: "locally-trusted-private-waivers", waivers };
}

export function assertApprovalBindings(approval: AttestationApproval, subject: SubjectLock, scope: ScopeLock, namespace: string): void {
  if (approval.subjectId !== subject.subjectId || approval.subjectId !== scope.subjectId || approval.policyDigest !== subject.policyDigest || approval.policyDigest !== scope.policyDigest || approval.subjectDigest !== subject.subjectDigest || approval.subjectDigest !== scope.subjectDigest || approval.protectedDigest !== scope.protectedDigest || approval.scopeLockDigest !== scope.scopeLockDigest || approval.claimNamespaceId !== namespace) throw new ContractError("approval-binding-mismatch");
}

export function assertClaimBindings(claim: PublicationClaim, approval: AttestationApproval, subject: SubjectLock, scope: ScopeLock, namespace: string): void {
  if (claim.approvalDigest !== computeApprovalDigest(approval) || claim.claimNamespaceId !== namespace || claim.subjectId !== subject.subjectId || claim.policyDigest !== scope.policyDigest || claim.subjectDigest !== scope.subjectDigest || claim.protectedDigest !== scope.protectedDigest || claim.scopeLockDigest !== scope.scopeLockDigest || claim.publicScopeRef !== approval.publicScopeRef || claim.publicApprovalRef !== approval.publicApprovalRef) throw new ContractError("claim-binding-mismatch");
}
