import { randomBytes } from "node:crypto";
import { rm } from "node:fs/promises";
import path from "node:path";
import { canonicalJson, compareCodeUnits, diceBigramPermille, normalizeTextV1, resolvePointer } from "./json.js";
import {
  ContractError,
  INPUT_BYTE_LIMITS,
  MAX_APPROVAL_LIFETIME_MS,
  assertApprovalBindings,
  assertClaimBindings,
  parseApproval,
  parseControlledAttestation,
  parseJsonText,
  parseManifest,
  parsePrivateBaseline,
  parsePrivateReport,
  parsePrivateWaivers,
  parsePublicationClaim,
  parseScopeLock,
  parseStateConfig,
  parseSubjectLock,
  verifyApproval,
  verifyControlledAttestationValue,
  verifyPublicationClaim,
} from "./manifest.js";
import {
  assertNoDirectoryContainment,
  assertNoPathAliases,
  ensureExistingPrivateDirectory,
  ensurePrivateDirectoryCreateOnly,
  fileIdentity,
  finalizePrivateClaimRead,
  manifestRoot,
  preparePrivateClaimForRead,
  secureReadJsonlProjected,
  secureReadPrivateText,
  secureReadText,
  SecureIoError,
  type ProjectionBudget,
  writeBufferCreateOnly,
  writeJsonCreateOnly,
} from "./secure-io.js";
import {
  generatePemKeyPair,
  identityForKey,
  keyIdForPublicKey,
  loadPrivateKey,
  loadPublicKey,
  publicKeyFromPrivate,
  signPayload,
} from "./crypto.js";
import {
  approvalSigningPayload,
  attestationSigningPayload,
  claimSigningPayload,
  computeApprovalDigest,
  computeAttestationDigest,
  computeClaimKey,
  computeFindingFingerprint,
  computePolicyDigest,
  computeProtectedDigest,
  computeScopeLockDigest,
  computeSubjectDigest,
} from "./protocol.js";
import {
  SCHEMA_VERSION,
  TOOL_VERSION,
  type ArtifactSnapshot,
  type ArtifactSpec,
  type AttestationApproval,
  type CheckSpec,
  type ComputeScopeLockOptions,
  type ControlledAttestation,
  type CreateApprovalOptions,
  type CreateAttestationOptions,
  type CreateBaselineOptions,
  type Digest,
  type FindingFingerprint,
  type FindingRule,
  type FreezeSubjectOptions,
  type GateSummary,
  type GenerateKeyPairOptions,
  type IncompleteReason,
  type InitializeStateOptions,
  type JsonRecord,
  type JsonValue,
  type Manifest,
  type PrivateBaseline,
  type PrivateFinding,
  type PrivateForensicReport,
  type PublicationClaim,
  type RecoverAttestationOptions,
  type RunGateOptions,
  type ScopeLock,
  type StateConfig,
  type SubjectLock,
  type VerifyAttestationOptions,
} from "./types.js";

interface ProjectionDescriptor { keys: string[]; pointers: string[]; mode: "raw" | "normalized" | "typed-string" | "typed-integer" | "answer-text" | "near-text"; protectedSide: boolean }
interface ProjectionPlan { descriptors: Map<string, ProjectionDescriptor[]>; overLimitArtifacts: Set<string>; overFanoutArtifacts: Set<string> }
interface ProjectionValue { values: JsonValue[]; comparable: boolean; canonicalKey: string; workBytes: number }
interface ProjectedRecord { ordinal: number; projections: Record<string, ProjectionValue> }
interface LoadedArtifact { spec: ArtifactSpec; records: ProjectedRecord[]; bytes: number; recordCount: number; digest: Digest; projectedBytes: number; projectionWorkBytes: number; dev: string; ino: string; realPath: string }
interface CandidateFinding {
  ruleId: FindingRule; edgeId: string; checkId: string; severity: "blocking" | "advisory"; approximate: boolean;
  exposureArtifactId: string; exposureOrdinal: number; exposurePointers: string[]; protectedArtifactId: string; protectedOrdinal: number; protectedPointers: string[];
  exposureProjection: JsonValue[]; protectedProjection: JsonValue[]; similarityPermille: number | null;
}

function reason(code: string, artifactId: string | null = null, recordOrdinal: number | null = null, pointer: string | null = null): IncompleteReason {
  return { code, artifactId, recordOrdinal, pointer };
}

function nowIso(): string { return new Date().toISOString(); }
const MAX_NORMALIZED_CODE_POINTS = 16_384;
const MAX_UNIQUE_SEMANTIC_DESCRIPTORS = 256;
const MAX_PROJECTION_KEYS_PER_ARTIFACT = 256;
const MAX_SINGLE_PROJECTION_BYTES = 4 * 1024 * 1024;
function assertMonotonic(startedAt: string, finishedAt: string): void {
  if (Date.parse(finishedAt) < Date.parse(startedAt)) throw new ContractError("clock-rollback-detected");
}
function snapshotSort(values: ArtifactSnapshot[]): ArtifactSnapshot[] { return values.sort((left, right) => compareCodeUnits(left.artifactId, right.artifactId)); }
function sameSnapshots(left: ArtifactSnapshot[], right: ArtifactSnapshot[]): boolean { return canonicalJson(left as unknown as JsonValue) === canonicalJson(right as unknown as JsonValue); }

async function readManifest(manifestPath: string): Promise<{ manifest: Manifest; root: string }> {
  const text = await secureReadText(manifestPath, INPUT_BYTE_LIMITS.manifest);
  return { manifest: parseManifest(parseJsonText(text, "invalid-manifest-json")), root: await manifestRoot(manifestPath) };
}

async function readOptionalPrivateContract<T>(filePath: string | undefined, limit: number, parser: (value: unknown) => T, code: string): Promise<T | undefined> {
  if (filePath === undefined) return undefined;
  return parser(parseJsonText(await secureReadPrivateText(filePath, limit), code));
}

async function readPrivateContract<T>(filePath: string, limit: number, parser: (value: unknown) => T, code: string, expectedLinks = 1n): Promise<T> {
  return parser(parseJsonText(await secureReadPrivateText(filePath, limit, expectedLinks), code));
}

async function readPublicKey(filePath: string): Promise<ReturnType<typeof loadPublicKey>> {
  return loadPublicKey(await secureReadText(filePath, INPUT_BYTE_LIMITS.pem));
}
async function readPrivateKey(filePath: string): Promise<ReturnType<typeof loadPrivateKey>> {
  return loadPrivateKey(await secureReadPrivateText(filePath, INPUT_BYTE_LIMITS.pem));
}

function projectionKey(side: "exposure" | "protected", edgeId: string, check: CheckSpec): string { return `${side}:${edgeId}:${check.id}`; }
function descriptorsFor(manifest: Manifest): ProjectionPlan {
  const output = new Map<string, ProjectionDescriptor[]>(); const bySemanticKey = new Map<string, Map<string, ProjectionDescriptor>>(); const keyCounts = new Map<string, number>(); const overLimitArtifacts = new Set<string>(); const overFanoutArtifacts = new Set<string>();
  const add = (artifactId: string, key: string, descriptor: Omit<ProjectionDescriptor, "keys">): void => {
    const keyCount = (keyCounts.get(artifactId) ?? 0) + 1; keyCounts.set(artifactId, keyCount); if (keyCount > MAX_PROJECTION_KEYS_PER_ARTIFACT) { overFanoutArtifacts.add(artifactId); return; }
    const current = output.get(artifactId) ?? [];
    const semanticKey = canonicalJson([descriptor.pointers, descriptor.mode, descriptor.protectedSide] as unknown as JsonValue);
    const semantic = bySemanticKey.get(artifactId) ?? new Map<string, ProjectionDescriptor>(); const existing = semantic.get(semanticKey);
    if (existing !== undefined) existing.keys.push(key);
    else if (current.length >= MAX_UNIQUE_SEMANTIC_DESCRIPTORS) overLimitArtifacts.add(artifactId);
    else { const added = { ...descriptor, keys: [key] }; current.push(added); semantic.set(semanticKey, added); }
    output.set(artifactId, current);
    bySemanticKey.set(artifactId, semantic);
  };
  for (const edge of manifest.edges) for (const check of edge.checks) {
    if (check.kind === "exact-projection") {
      add(edge.from, projectionKey("exposure", edge.id, check), { pointers: check.exposurePointers, mode: "raw", protectedSide: false }); add(edge.to, projectionKey("protected", edge.id, check), { pointers: check.protectedPointers, mode: "raw", protectedSide: true });
    } else if (check.kind === "normalized-overlap") {
      add(edge.from, projectionKey("exposure", edge.id, check), { pointers: check.exposurePointers, mode: "normalized", protectedSide: false }); add(edge.to, projectionKey("protected", edge.id, check), { pointers: check.protectedPointers, mode: "normalized", protectedSide: true });
    } else if (check.kind === "typed-id-overlap") {
      const mode = check.valueType === "string" ? "typed-string" : "typed-integer"; add(edge.from, projectionKey("exposure", edge.id, check), { pointers: [check.exposurePointer], mode, protectedSide: false }); add(edge.to, projectionKey("protected", edge.id, check), { pointers: [check.protectedPointer], mode, protectedSide: true });
    } else if (check.kind === "answer-leakage") {
      add(edge.from, projectionKey("exposure", edge.id, check), { pointers: [check.exposureFieldPointer], mode: "answer-text", protectedSide: false }); add(edge.to, projectionKey("protected", edge.id, check), { pointers: [check.protectedTargetPointer], mode: "answer-text", protectedSide: true });
    } else {
      add(edge.from, projectionKey("exposure", edge.id, check), { pointers: [check.exposurePointer], mode: "near-text", protectedSide: false }); add(edge.to, projectionKey("protected", edge.id, check), { pointers: [check.protectedPointer], mode: "near-text", protectedSide: true });
    }
  }
  return { descriptors: output, overLimitArtifacts, overFanoutArtifacts };
}

function projectValue(record: JsonRecord, descriptor: ProjectionDescriptor, budget: ProjectionBudget): { projection?: ProjectionValue; issue?: { code: string; pointer: string | null } } {
  const values: JsonValue[] = [];
  let projectionWorkBytes = 0;
  const consumeWork = (bytes: number, pointer: string | null): { code: string; pointer: string | null } | undefined => {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > MAX_SINGLE_PROJECTION_BYTES - projectionWorkBytes) return { code: "single-projection-budget-exceeded", pointer };
    if (!budget.consumeProjectionWorkBytes(bytes)) return { code: "projection-work-budget-exceeded", pointer };
    projectionWorkBytes += bytes;
    return undefined;
  };
  const requireWorkHeadroom = (pointer: string | null): { code: string; pointer: string | null } | undefined => {
    if (projectionWorkBytes >= MAX_SINGLE_PROJECTION_BYTES) return { code: "single-projection-budget-exceeded", pointer };
    if (budget.remainingProjectionWorkBytes <= 0) return { code: "projection-work-budget-exceeded", pointer };
    return undefined;
  };
  if (budget.remainingProjectedBytes <= 0) return { issue: { code: "projected-byte-budget-exceeded", pointer: null } };
  const initialIssue = consumeWork(1, null); if (initialIssue !== undefined) return { issue: initialIssue };
  for (const pointer of descriptor.pointers) {
    const pointerIssue = consumeWork(Math.max(1, Buffer.byteLength(pointer)), pointer); if (pointerIssue !== undefined) return { issue: pointerIssue };
    const value = resolvePointer(record, pointer);
    if (value === undefined) return { issue: { code: "missing-pointer", pointer } };
    if (descriptor.mode === "normalized" || descriptor.mode === "near-text") {
      if (typeof value !== "string") return { issue: { code: "pointer-type-error", pointer } };
      const sourceIssue = consumeWork(Math.max(1, Buffer.byteLength(value)), pointer); if (sourceIssue !== undefined) return { issue: sourceIssue }; const beforeNormalize = requireWorkHeadroom(pointer); if (beforeNormalize !== undefined) return { issue: beforeNormalize };
      const normalized = normalizeTextV1(value); const normalizedIssue = consumeWork(Math.max(1, Buffer.byteLength(normalized)), pointer); if (normalizedIssue !== undefined) return { issue: normalizedIssue }; if ([...normalized].length > MAX_NORMALIZED_CODE_POINTS) return { issue: { code: "normalized-value-too-long", pointer } }; if (descriptor.protectedSide && normalized.length === 0) return { issue: { code: "empty-protected-value", pointer } }; values.push(normalized);
    } else if (descriptor.mode === "typed-string") {
      if (typeof value !== "string") return { issue: { code: "pointer-type-error", pointer } }; const valueIssue = consumeWork(Math.max(1, Buffer.byteLength(value)), pointer); if (valueIssue !== undefined) return { issue: valueIssue }; if (descriptor.protectedSide && value.length === 0) return { issue: { code: "empty-protected-value", pointer } }; values.push(value);
    } else if (descriptor.mode === "typed-integer") {
      if (typeof value !== "number" || !Number.isSafeInteger(value)) return { issue: { code: "pointer-type-error", pointer } }; const valueIssue = consumeWork(Math.max(1, Buffer.byteLength(String(value))), pointer); if (valueIssue !== undefined) return { issue: valueIssue }; values.push(value);
    } else if (descriptor.mode === "answer-text") {
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") return { issue: { code: "pointer-type-error", pointer } }; const source = String(value); const sourceIssue = consumeWork(Math.max(1, Buffer.byteLength(source)), pointer); if (sourceIssue !== undefined) return { issue: sourceIssue }; const beforeNormalize = requireWorkHeadroom(pointer); if (beforeNormalize !== undefined) return { issue: beforeNormalize }; const normalized = normalizeTextV1(source); const normalizedIssue = consumeWork(Math.max(1, Buffer.byteLength(normalized)), pointer); if (normalizedIssue !== undefined) return { issue: normalizedIssue }; if ([...normalized].length > MAX_NORMALIZED_CODE_POINTS) return { issue: { code: "normalized-value-too-long", pointer } }; if (descriptor.protectedSide && normalized.length === 0) return { issue: { code: "empty-protected-value", pointer } }; values.push(normalized);
    } else values.push(value);
  }
  if (budget.remainingProjectedBytes <= 0) return { issue: { code: "projected-byte-budget-exceeded", pointer: null } };
  const beforeCanonical = requireWorkHeadroom(null); if (beforeCanonical !== undefined) return { issue: beforeCanonical };
  const canonicalKey = canonicalJson(values); const canonicalBytes = Buffer.byteLength(canonicalKey); const canonicalIssue = consumeWork(Math.max(1, canonicalBytes), null); if (canonicalIssue !== undefined) return { issue: canonicalIssue };
  const projectedBytes = Buffer.byteLength(`[true,${canonicalKey}]`); if (projectedBytes > MAX_SINGLE_PROJECTION_BYTES) return { issue: { code: "single-projection-budget-exceeded", pointer: null } }; if (!budget.consumeProjectedBytes(projectedBytes)) return { issue: { code: "projected-byte-budget-exceeded", pointer: null } };
  return { projection: { values, comparable: true, canonicalKey, workBytes: Math.max(1, canonicalBytes) } };
}

async function loadArtifacts(manifest: Manifest, root: string, specs: ArtifactSpec[] = manifest.artifacts): Promise<{ loaded: Map<string, LoadedArtifact>; exposure: ArtifactSnapshot[]; protected: ArtifactSnapshot[]; reasons: IncompleteReason[]; bytesRead: number; projectedBytes: number; projectionWorkBytes: number; recordsRead: number }> {
  const plan = descriptorsFor(manifest); const loaded = new Map<string, LoadedArtifact>(); const exposure: ArtifactSnapshot[] = []; const protectedSnapshots: ArtifactSnapshot[] = []; const reasons: IncompleteReason[] = [];
  const physical = new Map<string, { id: string; role: ArtifactSpec["role"] }>(); let bytesRead = 0; let projectedBytes = 0; let projectionWorkBytes = 0; let recordsRead = 0;
  for (const spec of specs) {
    const artifactDescriptors = plan.descriptors.get(spec.id) ?? [];
    if (plan.overLimitArtifacts.has(spec.id)) { reasons.push(reason("semantic-descriptor-budget-exceeded", spec.id)); continue; }
    if (plan.overFanoutArtifacts.has(spec.id)) { reasons.push(reason("projection-key-budget-exceeded", spec.id)); continue; }
    const remainingBytes = manifest.limits.maxTotalBytes - bytesRead; const remainingProjected = manifest.limits.maxProjectedBytes - projectedBytes; const remainingProjectionWork = manifest.limits.maxProjectionWorkBytes - projectionWorkBytes;
    if (remainingBytes <= 0 || remainingProjected <= 0 || remainingProjectionWork <= 0) { reasons.push(reason(remainingBytes <= 0 ? "total-byte-budget-exceeded" : remainingProjected <= 0 ? "projected-byte-budget-exceeded" : "projection-work-budget-exceeded", spec.id)); continue; }
    const result = await secureReadJsonlProjected<ProjectedRecord>(root, spec.path, { maxRecords: manifest.limits.maxRecordsPerFile, maxLineBytes: manifest.limits.maxLineBytes, maxFileBytes: remainingBytes, maxProjectedBytes: remainingProjected, maxProjectionWorkBytes: remainingProjectionWork }, (record, ordinal, budget) => {
      const projections: Record<string, ProjectionValue> = {};
      for (const descriptor of artifactDescriptors) { const value = projectValue(record, descriptor, budget); if (value.issue !== undefined) return { issue: value.issue }; const projection = value.projection as ProjectionValue; for (const key of descriptor.keys) projections[key] = projection; }
      return { value: { ordinal, projections } };
    });
    bytesRead += result.bytes; projectedBytes += result.projectedBytes; projectionWorkBytes += result.projectionWorkBytes; recordsRead += result.records;
    if (result.issue !== undefined) { reasons.push(reason(result.issue.code, spec.id, result.issue.recordOrdinal, result.issue.pointer)); continue; }
    if (result.identity === undefined || result.realPath === undefined) { reasons.push(reason("missing-file-identity", spec.id)); continue; }
    const inode = `${result.identity.dev}:${result.identity.ino}`; const previous = physical.get(inode);
    if (previous !== undefined) { reasons.push(reason(previous.role === spec.role ? "artifact-physical-alias" : "exposure-protected-physical-alias", spec.id)); continue; }
    physical.set(inode, { id: spec.id, role: spec.role });
    const artifact: LoadedArtifact = { spec, records: result.projected, bytes: result.bytes, recordCount: result.records, digest: result.digest, projectedBytes: result.projectedBytes, projectionWorkBytes: result.projectionWorkBytes, dev: result.identity.dev, ino: result.identity.ino, realPath: result.realPath };
    loaded.set(spec.id, artifact); const snapshot = { artifactId: spec.id, digest: result.digest, bytes: result.bytes, records: result.records };
    (spec.role === "exposure" ? exposure : protectedSnapshots).push(snapshot);
  }
  return { loaded, exposure: snapshotSort(exposure), protected: snapshotSort(protectedSnapshots), reasons, bytesRead, projectedBytes, projectionWorkBytes, recordsRead };
}

function candidateMetrics(manifest: Manifest, loaded: Map<string, LoadedArtifact>): { candidates?: number; comparisonWorkBytes?: number; candidateBudgetExceeded: boolean; comparisonWorkBudgetExceeded: boolean } {
  let candidates = 0; let candidateBudgetExceeded = false;
  let comparisonWorkBytes = 0;
  let comparisonWorkBudgetExceeded = false;
  const addCapped = (current: number, value: number, limit: number): { value: number; exceeded: boolean } => value > limit - current ? { value: limit, exceeded: true } : { value: current + value, exceeded: false };
  const addProductCapped = (current: number, left: number, right: number, limit: number): { value: number; exceeded: boolean } => right !== 0 && left > Math.floor((limit - current) / right) ? { value: limit, exceeded: true } : { value: current + left * right, exceeded: false };
  for (const edge of manifest.edges) {
    const left = loaded.get(edge.from); const right = loaded.get(edge.to); if (left === undefined || right === undefined) return { candidateBudgetExceeded, comparisonWorkBudgetExceeded };
    for (const check of edge.checks) {
      const productResult = addProductCapped(candidates, left.records.length, right.records.length, manifest.limits.maxCandidates); candidates = productResult.value;
      if (productResult.exceeded) return { candidates, comparisonWorkBytes, candidateBudgetExceeded: true, comparisonWorkBudgetExceeded };
      const leftKey = projectionKey("exposure", edge.id, check); const rightKey = projectionKey("protected", edge.id, check);
      for (const record of left.records) { const value = record.projections[leftKey] as ProjectionValue; const result = addProductCapped(comparisonWorkBytes, value.workBytes, right.records.length, manifest.limits.maxComparisonWorkBytes); comparisonWorkBytes = result.value; if (result.exceeded) return { candidates, comparisonWorkBytes, candidateBudgetExceeded, comparisonWorkBudgetExceeded: true }; }
      for (const record of right.records) { const value = record.projections[rightKey] as ProjectionValue; const result = addProductCapped(comparisonWorkBytes, value.workBytes, left.records.length, manifest.limits.maxComparisonWorkBytes); comparisonWorkBytes = result.value; if (result.exceeded) return { candidates, comparisonWorkBytes, candidateBudgetExceeded, comparisonWorkBudgetExceeded: true }; }
    }
  }
  return { candidates, comparisonWorkBytes, candidateBudgetExceeded, comparisonWorkBudgetExceeded };
}
function compare(check: CheckSpec, exposureProjection: ProjectionValue, protectedProjection: ProjectionValue): { matched: boolean; similarityPermille: number | null } {
  if (!exposureProjection.comparable || !protectedProjection.comparable) return { matched: false, similarityPermille: null };
  const exposure = exposureProjection.values;
  const protectedValues = protectedProjection.values;
  if (check.kind === "exact-projection" || check.kind === "normalized-overlap" || check.kind === "typed-id-overlap") return { matched: exposureProjection.canonicalKey === protectedProjection.canonicalKey, similarityPermille: null };
  if (check.kind === "answer-leakage") return { matched: (exposure[0] as string).includes(protectedValues[0] as string), similarityPermille: null };
  const left = exposure[0] as string; const right = protectedValues[0] as string; const similarityPermille = diceBigramPermille(left, right); return { matched: [...left].length >= check.minimumNormalizedLength && [...right].length >= check.minimumNormalizedLength && similarityPermille >= check.thresholdPermille, similarityPermille };
}
function ruleFor(check: CheckSpec): Pick<CandidateFinding, "ruleId" | "severity" | "approximate" | "exposurePointers" | "protectedPointers"> {
  if (check.kind === "exact-projection") return { ruleId: "exact-projection-overlap", severity: "blocking", approximate: false, exposurePointers: check.exposurePointers, protectedPointers: check.protectedPointers };
  if (check.kind === "normalized-overlap") return { ruleId: "normalized-overlap-v1", severity: "blocking", approximate: false, exposurePointers: check.exposurePointers, protectedPointers: check.protectedPointers };
  if (check.kind === "typed-id-overlap") return { ruleId: "typed-id-overlap", severity: "blocking", approximate: false, exposurePointers: [check.exposurePointer], protectedPointers: [check.protectedPointer] };
  if (check.kind === "answer-leakage") return { ruleId: "protected-target-in-exposure-field", severity: "blocking", approximate: false, exposurePointers: [check.exposureFieldPointer], protectedPointers: [check.protectedTargetPointer] };
  return { ruleId: "near-match-advisory-v1", severity: "advisory", approximate: true, exposurePointers: [check.exposurePointer], protectedPointers: [check.protectedPointer] };
}
function analyze(manifest: Manifest, loaded: Map<string, LoadedArtifact>): { candidatesEvaluated: number; findings: CandidateFinding[]; issue?: string } {
  let candidatesEvaluated = 0; const findings: CandidateFinding[] = [];
  for (const edge of manifest.edges) { const exposure = loaded.get(edge.from); const protectedArtifact = loaded.get(edge.to); if (exposure === undefined || protectedArtifact === undefined) return { candidatesEvaluated, findings: [], issue: "artifact-not-read" };
    for (const check of edge.checks) for (const exposureRecord of exposure.records) for (const protectedRecord of protectedArtifact.records) {
      candidatesEvaluated += 1; const left = exposureRecord.projections[projectionKey("exposure", edge.id, check)] as ProjectionValue; const right = protectedRecord.projections[projectionKey("protected", edge.id, check)] as ProjectionValue; const result = compare(check, left, right); if (!result.matched) continue;
      if (findings.length >= manifest.limits.maxFindings) return { candidatesEvaluated, findings: [], issue: "finding-budget-exceeded" };
      findings.push({ ...ruleFor(check), edgeId: edge.id, checkId: check.id, exposureArtifactId: exposure.spec.id, exposureOrdinal: exposureRecord.ordinal, protectedArtifactId: protectedArtifact.spec.id, protectedOrdinal: protectedRecord.ordinal, exposureProjection: left.values, protectedProjection: right.values, similarityPermille: result.similarityPermille });
    }
  } return { candidatesEvaluated, findings };
}
function findingFingerprint(candidate: CandidateFinding, scope: { subjectId: string | null; policyDigest: Digest; subjectDigest: Digest; protectedDigest: Digest; scopeLockDigest: Digest }): FindingFingerprint {
  return computeFindingFingerprint({
    ...scope,
    ruleId: candidate.ruleId,
    edgeId: candidate.edgeId,
    checkId: candidate.checkId,
    exposureArtifactId: candidate.exposureArtifactId,
    exposureOrdinal: candidate.exposureOrdinal,
    exposurePointers: candidate.exposurePointers,
    protectedArtifactId: candidate.protectedArtifactId,
    protectedOrdinal: candidate.protectedOrdinal,
    protectedPointers: candidate.protectedPointers,
    exposureProjection: candidate.exposureProjection,
    protectedProjection: candidate.protectedProjection,
    similarityPermille: candidate.similarityPermille,
  });
}

interface GateExecution { report: PrivateForensicReport; subjectLock?: SubjectLock; scopeLock: ScopeLock }
async function executeGate(options: RunGateOptions, expectedScope?: ScopeLock): Promise<GateExecution> {
  const scanStartedAt = nowIso(); const { manifest, root } = await readManifest(options.manifestPath); const subjectLock = await readOptionalPrivateContract(options.subjectLockPath, INPUT_BYTE_LIMITS.subjectLock, parseSubjectLock, "invalid-subject-lock-json");
  const baseline = await readOptionalPrivateContract(options.baselinePath, INPUT_BYTE_LIMITS.baseline, parsePrivateBaseline, "invalid-baseline-json"); const waivers = await readOptionalPrivateContract(options.waiverPath, INPUT_BYTE_LIMITS.waivers, parsePrivateWaivers, "invalid-waivers-json"); const loaded = await loadArtifacts(manifest, root);
  const policyDigest = computePolicyDigest(manifest); const subjectId = subjectLock?.subjectId ?? null; const subjectDigest = computeSubjectDigest(subjectId ?? "unfrozen", loaded.exposure); const protectedDigest = computeProtectedDigest(loaded.protected);
  const scopeInput = { subjectId: subjectId ?? "unfrozen", policyDigest, subjectDigest, protectedDigest, exposureArtifacts: loaded.exposure, protectedArtifacts: loaded.protected }; const scopeLockDigest = computeScopeLockDigest(scopeInput); const scopeLock: ScopeLock = { kind: "holdout-witness-scope-lock", schemaVersion: SCHEMA_VERSION, sensitivity: "private-scope-lock", ...scopeInput, scopeLockDigest };
  const reasons = [...loaded.reasons]; if (loaded.exposure.length !== manifest.artifacts.filter((item) => item.role === "exposure").length) reasons.push(reason("exposure-artifact-not-read")); if (loaded.protected.length !== manifest.artifacts.filter((item) => item.role === "protected").length) reasons.push(reason("protected-artifact-not-read"));
  if (subjectLock !== undefined && (subjectLock.policyDigest !== policyDigest || subjectLock.subjectDigest !== subjectDigest || !sameSnapshots(subjectLock.artifacts, loaded.exposure))) reasons.push(reason("subject-lock-mismatch"));
  if (expectedScope !== undefined && (expectedScope.subjectId !== scopeLock.subjectId || expectedScope.policyDigest !== scopeLock.policyDigest || expectedScope.subjectDigest !== scopeLock.subjectDigest || expectedScope.protectedDigest !== scopeLock.protectedDigest || expectedScope.scopeLockDigest !== scopeLock.scopeLockDigest || !sameSnapshots(expectedScope.exposureArtifacts, scopeLock.exposureArtifacts) || !sameSnapshots(expectedScope.protectedArtifacts, scopeLock.protectedArtifacts))) reasons.push(reason("scope-lock-mismatch"));
  const metrics = candidateMetrics(manifest, loaded.loaded); const eligibleCandidates = metrics.candidates; if (eligibleCandidates === undefined || metrics.candidateBudgetExceeded) reasons.push(reason("candidate-budget-exceeded")); if (metrics.comparisonWorkBytes === undefined || metrics.comparisonWorkBudgetExceeded) reasons.push(reason("comparison-work-budget-exceeded")); if (eligibleCandidates === 0) reasons.push(reason("zero-eligible-candidates"));
  const baselineMatches = baseline !== undefined && baseline.policyDigest === policyDigest && baseline.subjectDigest === subjectDigest && baseline.protectedDigest === protectedDigest && baseline.scopeLockDigest === scopeLockDigest; if (baseline !== undefined && !baselineMatches) reasons.push(reason("baseline-scope-mismatch"));
  const analyzed = reasons.length === 0 ? analyze(manifest, loaded.loaded) : { candidatesEvaluated: 0, findings: [] as CandidateFinding[], issue: undefined }; if (analyzed.issue !== undefined) reasons.push(reason(analyzed.issue));
  const baselineIds = new Set(baselineMatches ? baseline?.findingFingerprints ?? [] : []); const currentIds = new Set<FindingFingerprint>(); const waiverByFingerprint = new Map((waivers?.waivers ?? []).map((waiver) => [waiver.findingFingerprint, waiver])); const privateFindings: PrivateFinding[] = [];
  let evidenceBytes = 0; let applied = 0; let expired = 0;
  if (reasons.length === 0) for (const candidate of analyzed.findings) {
    const fingerprint = findingFingerprint(candidate, { subjectId, policyDigest, subjectDigest, protectedDigest, scopeLockDigest }); currentIds.add(fingerprint); const waiver = waiverByFingerprint.get(fingerprint);
    const scanStartedMs = Date.parse(scanStartedAt); const validWaiver = waiver !== undefined && waiver.policyDigest === policyDigest && waiver.subjectDigest === subjectDigest && waiver.protectedDigest === protectedDigest && waiver.scopeLockDigest === scopeLockDigest && Date.parse(waiver.createdAt) <= scanStartedMs;
    if (waiver !== undefined && !validWaiver) reasons.push(reason("waiver-scope-or-future-mismatch"));
    const evidence = { exposureProjection: candidate.exposureProjection, protectedProjection: candidate.protectedProjection, similarityPermille: candidate.similarityPermille }; evidenceBytes += Buffer.byteLength(canonicalJson(evidence as unknown as JsonValue)); if (evidenceBytes > manifest.limits.maxEvidenceBytes) { reasons.push(reason("evidence-byte-budget-exceeded")); break; }
    privateFindings.push({ fingerprint, ruleId: candidate.ruleId, edgeId: candidate.edgeId, checkId: candidate.checkId, severity: candidate.severity, approximate: candidate.approximate, exposure: { artifactId: candidate.exposureArtifactId, recordOrdinal: candidate.exposureOrdinal, pointers: candidate.exposurePointers }, protected: { artifactId: candidate.protectedArtifactId, recordOrdinal: candidate.protectedOrdinal, pointers: candidate.protectedPointers }, baselineStatus: baselineIds.has(fingerprint) ? "unchanged" : "new", waived: false, evidence });
  }
  const scanFinishedAt = nowIso(); assertMonotonic(scanStartedAt, scanFinishedAt);
  if (waivers !== undefined && reasons.length === 0) for (const finding of privateFindings) { const waiver = waiverByFingerprint.get(finding.fingerprint); if (waiver === undefined) continue; if (!(Date.parse(waiver.createdAt) <= Date.parse(scanStartedAt) && Date.parse(scanStartedAt) <= Date.parse(scanFinishedAt) && Date.parse(scanFinishedAt) < Date.parse(waiver.expiresAt))) { expired += 1; continue; } finding.waived = true; applied += 1; }
  privateFindings.sort((left, right) => compareCodeUnits(left.fingerprint, right.fingerprint)); const incomplete = reasons.length > 0; const findings = incomplete ? [] : privateFindings; const blocking = findings.filter((finding) => finding.severity === "blocking" && !finding.waived).length; const advisory = findings.filter((finding) => finding.severity === "advisory").length; const outcome = incomplete ? "incomplete" : blocking > 0 ? "fail" : "pass"; const exitCode = incomplete ? 3 : blocking > 0 ? 1 : 0;
  const report: PrivateForensicReport = { kind: "holdout-witness-private-forensic-report", schemaVersion: SCHEMA_VERSION, sensitivity: "private-forensic", tool: { name: "Holdout Witness", version: TOOL_VERSION }, scanStartedAt, scanFinishedAt, scope: { policyDigest, subjectDigest, protectedDigest, scopeLockDigest, subjectId, frozen: subjectLock !== undefined }, completion: incomplete ? "incomplete" : "complete", outcome, exitCode, coverage: { artifactsDeclared: manifest.artifacts.length, artifactsRead: loaded.loaded.size, recordsRead: loaded.recordsRead, eligibleCandidates: eligibleCandidates ?? 0, candidatesEvaluated: incomplete ? 0 : analyzed.candidatesEvaluated }, resources: { bytesRead: loaded.bytesRead, projectedBytes: loaded.projectedBytes, projectionWorkBytes: loaded.projectionWorkBytes, comparisonWorkBytes: metrics.comparisonWorkBytes ?? 0, evidenceBytes: incomplete ? 0 : evidenceBytes, limits: manifest.limits }, baseline: { used: baseline !== undefined, matchingScope: baselineMatches, new: incomplete ? 0 : findings.filter((finding) => finding.baselineStatus === "new").length, unchanged: incomplete ? 0 : findings.filter((finding) => finding.baselineStatus === "unchanged").length, resolved: incomplete ? 0 : [...baselineIds].filter((entry) => !currentIds.has(entry)).length }, waivers: { used: waivers !== undefined, applied: incomplete ? 0 : applied, expired: incomplete ? 0 : expired, unused: incomplete ? 0 : [...waiverByFingerprint.keys()].filter((entry) => !currentIds.has(entry)).length }, decision: { blockingFindings: blocking, advisoryFindings: advisory, baselineIndependent: true, authoritativeFindings: !incomplete, attestationEligible: !incomplete && subjectLock !== undefined && baseline === undefined && waivers === undefined && expectedScope !== undefined }, incompleteReasons: reasons, findings };
  return { report, ...(subjectLock === undefined ? {} : { subjectLock }), scopeLock };
}

async function maybeWriteReport(pathValue: string | undefined, report: PrivateForensicReport): Promise<void> {
  if (pathValue !== undefined) await writeJsonCreateOnly(pathValue, parsePrivateReport(report));
}
async function assertArtifactAliases(manifestPath: string, manifest: Manifest, artifacts: ArtifactSpec[] = manifest.artifacts): Promise<void> {
  const root = await manifestRoot(manifestPath); const identities = new Map<string, ArtifactSpec>();
  for (const artifact of artifacts) { const identity = await fileIdentity(path.resolve(root, ...artifact.path.split("/"))); const key = `${identity.dev}:${identity.ino}`; const previous = identities.get(key); if (previous !== undefined) throw new ContractError(previous.role === artifact.role ? "artifact-physical-alias" : "exposure-protected-physical-alias"); identities.set(key, artifact); }
}

export async function generateKeyPair(options: GenerateKeyPairOptions): Promise<{ keyId: string; role: GenerateKeyPairOptions["role"] }> {
  await assertNoPathAliases([{ label: "private-key", path: options.privateKeyPath, mayBeMissing: true }, { label: "public-key", path: options.publicKeyPath, mayBeMissing: true }]); const pair = generatePemKeyPair(); await writeBufferCreateOnly(options.privateKeyPath, Buffer.from(pair.privateKeyPem), 0o600); await writeBufferCreateOnly(options.publicKeyPath, Buffer.from(pair.publicKeyPem), 0o644); return { keyId: pair.keyId, role: options.role };
}

export async function freezeSubject(options: FreezeSubjectOptions): Promise<SubjectLock> {
  await assertNoPathAliases([{ label: "manifest", path: options.manifestPath }, { label: "subject-lock-output", path: options.outPath, mayBeMissing: true }]); const { manifest, root } = await readManifest(options.manifestPath); const exposureArtifacts = manifest.artifacts.filter((item) => item.role === "exposure"); await assertArtifactAliases(options.manifestPath, manifest, exposureArtifacts); const loaded = await loadArtifacts(manifest, root, exposureArtifacts); if (loaded.reasons.length > 0 || loaded.exposure.length !== exposureArtifacts.length) throw new SecureIoError("freeze-incomplete");
  const lock: SubjectLock = { kind: "holdout-witness-subject-lock", schemaVersion: SCHEMA_VERSION, sensitivity: "private-subject-lock", subjectId: options.subjectId, policyDigest: computePolicyDigest(manifest), subjectDigest: computeSubjectDigest(options.subjectId, loaded.exposure), artifacts: loaded.exposure }; const parsed = parseSubjectLock(lock); await writeJsonCreateOnly(options.outPath, parsed); return parsed;
}

export async function computeScopeLock(options: ComputeScopeLockOptions): Promise<ScopeLock> {
  await assertNoPathAliases([{ label: "manifest", path: options.manifestPath }, { label: "subject-lock", path: options.subjectLockPath }, { label: "scope-lock-output", path: options.outPath, mayBeMissing: true }]); const { manifest, root } = await readManifest(options.manifestPath); await assertArtifactAliases(options.manifestPath, manifest); const subject = await readPrivateContract(options.subjectLockPath, INPUT_BYTE_LIMITS.subjectLock, parseSubjectLock, "invalid-subject-lock-json"); const loaded = await loadArtifacts(manifest, root); if (loaded.reasons.length > 0) throw new SecureIoError("scope-incomplete"); const input = { subjectId: subject.subjectId, policyDigest: computePolicyDigest(manifest), subjectDigest: computeSubjectDigest(subject.subjectId, loaded.exposure), protectedDigest: computeProtectedDigest(loaded.protected), exposureArtifacts: loaded.exposure, protectedArtifacts: loaded.protected }; if (subject.policyDigest !== input.policyDigest || subject.subjectDigest !== input.subjectDigest || !sameSnapshots(subject.artifacts, loaded.exposure)) throw new ContractError("subject-lock-mismatch"); const lock: ScopeLock = { kind: "holdout-witness-scope-lock", schemaVersion: SCHEMA_VERSION, sensitivity: "private-scope-lock", ...input, scopeLockDigest: computeScopeLockDigest(input) }; const parsed = parseScopeLock(lock); await writeJsonCreateOnly(options.outPath, parsed); return parsed;
}

function opaqueRef(prefix: string): string { return `${prefix}-${randomBytes(24).toString("base64url")}`; }
export async function createApproval(options: CreateApprovalOptions): Promise<AttestationApproval> {
  await assertNoPathAliases([{ label: "manifest", path: options.manifestPath }, { label: "subject-lock", path: options.subjectLockPath }, { label: "scope-lock", path: options.scopeLockPath }, { label: "authority-private-key", path: options.authorityPrivateKeyPath }, { label: "approval-output", path: options.outPath, mayBeMissing: true }]);
  const { manifest } = await readManifest(options.manifestPath); const subject = await readPrivateContract(options.subjectLockPath, INPUT_BYTE_LIMITS.subjectLock, parseSubjectLock, "invalid-subject-lock-json"); const scope = await readPrivateContract(options.scopeLockPath, INPUT_BYTE_LIMITS.scopeLock, parseScopeLock, "invalid-scope-lock-json"); if (computePolicyDigest(manifest) !== subject.policyDigest) throw new ContractError("manifest-binding-mismatch");
  const privateKey = await readPrivateKey(options.authorityPrivateKeyPath); const publicKey = publicKeyFromPrivate(privateKey); const approvedAt = nowIso(); const expiresAt = options.expiresAt ?? new Date(Date.parse(approvedAt) + 24 * 60 * 60 * 1000).toISOString(); if (Date.parse(expiresAt) <= Date.parse(approvedAt) || Date.parse(expiresAt) - Date.parse(approvedAt) > MAX_APPROVAL_LIFETIME_MS) throw new ContractError("invalid-approval-window");
  const unsigned: Omit<AttestationApproval, "signature"> = { kind: "holdout-witness-attestation-approval", schemaVersion: SCHEMA_VERSION, tool: { name: "Holdout Witness", version: TOOL_VERSION }, approvalId: options.approvalId, subjectId: subject.subjectId, policyDigest: scope.policyDigest, subjectDigest: scope.subjectDigest, protectedDigest: scope.protectedDigest, scopeLockDigest: scope.scopeLockDigest, claimNamespaceId: options.claimNamespaceId, publicScopeRef: opaqueRef("scope"), publicApprovalRef: opaqueRef("approval"), approvedAt, expiresAt, nonAdaptiveDeclared: true, publishBothOutcomes: true, signer: { ...identityForKey("approval-authority", publicKey), role: "approval-authority" } };
  const approval = parseApproval({ ...unsigned, signature: signPayload(privateKey, "holdout-witness/approval-signature/v2", approvalSigningPayload(unsigned)) }); assertApprovalBindings(approval, subject, scope, options.claimNamespaceId); verifyApproval(approval, publicKey); await writeJsonCreateOnly(options.outPath, approval); return approval;
}

export async function initializeState(options: InitializeStateOptions): Promise<StateConfig> {
  assertNoDirectoryContainment([
    { leftLabel: "state-root", leftPath: options.rootPath, rightLabel: "witness-public-key", rightPath: options.witnessPublicKeyPath },
    { leftLabel: "state-config", leftPath: path.join(options.rootPath, "config.json"), rightLabel: "witness-public-key", rightPath: options.witnessPublicKeyPath },
    { leftLabel: "state-claims", leftPath: path.join(options.rootPath, "claims"), rightLabel: "witness-public-key", rightPath: options.witnessPublicKeyPath },
  ]);
  const publicKey = await readPublicKey(options.witnessPublicKeyPath);
  const config = parseStateConfig({ kind: "holdout-witness-state-config", schemaVersion: SCHEMA_VERSION, sensitivity: "private-state-config", claimNamespaceId: options.claimNamespaceId, witnessKeyId: keyIdForPublicKey(publicKey) });
  let root: string | undefined;
  try {
    root = await ensurePrivateDirectoryCreateOnly(options.rootPath);
    await ensurePrivateDirectoryCreateOnly(path.join(root, "claims"));
    await writeJsonCreateOnly(path.join(root, "config.json"), config);
    return config;
  } catch (error) {
    if (root !== undefined) await rm(root, { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

export async function runGate(options: RunGateOptions): Promise<GateSummary> {
  const aliases = [{ label: "manifest", path: options.manifestPath }, ...(options.subjectLockPath === undefined ? [] : [{ label: "subject-lock", path: options.subjectLockPath }]), ...(options.baselinePath === undefined ? [] : [{ label: "baseline", path: options.baselinePath }]), ...(options.waiverPath === undefined ? [] : [{ label: "waivers", path: options.waiverPath }]), ...(options.privateReportPath === undefined ? [] : [{ label: "private-report", path: options.privateReportPath, mayBeMissing: true }])]; await assertNoPathAliases(aliases); const execution = await executeGate(options); await maybeWriteReport(options.privateReportPath, execution.report); return { completion: execution.report.completion, outcome: execution.report.outcome, exitCode: execution.report.exitCode };
}

export async function createBaseline(options: CreateBaselineOptions): Promise<PrivateBaseline> {
  await assertNoPathAliases([{ label: "manifest", path: options.manifestPath }, { label: "subject-lock", path: options.subjectLockPath }, { label: "baseline-output", path: options.outPath, mayBeMissing: true }]); const execution = await executeGate({ manifestPath: options.manifestPath, subjectLockPath: options.subjectLockPath }); if (execution.report.completion !== "complete" || !execution.report.decision.authoritativeFindings) throw new ContractError("baseline-requires-complete-rescan"); const baseline: PrivateBaseline = { kind: "holdout-witness-private-baseline", schemaVersion: SCHEMA_VERSION, sensitivity: "private-baseline", policyDigest: execution.report.scope.policyDigest, subjectDigest: execution.report.scope.subjectDigest, protectedDigest: execution.report.scope.protectedDigest, scopeLockDigest: execution.report.scope.scopeLockDigest, findingFingerprints: execution.report.findings.map((finding) => finding.fingerprint) }; const parsed = parsePrivateBaseline(baseline); await writeJsonCreateOnly(options.outPath, parsed); return parsed;
}

function claimFileName(key: Digest): string { return `${key.replace(":", "-")}.json`; }
async function readState(rootPath: string): Promise<{ root: string; claims: string; config: StateConfig }> {
  const root = await ensureExistingPrivateDirectory(rootPath); const claims = await ensureExistingPrivateDirectory(path.join(root, "claims")); const config = await readPrivateContract(path.join(root, "config.json"), INPUT_BYTE_LIMITS.stateConfig, parseStateConfig, "invalid-state-config-json"); return { root, claims, config };
}
async function writeAttestationOutput(outPath: string, attestation: ControlledAttestation, trustedPublicKey: ReturnType<typeof loadPublicKey>): Promise<void> {
  try { await writeJsonCreateOnly(outPath, attestation, 0o644); } catch (error) { if (!(error instanceof SecureIoError) || error.code !== "output-exists") throw error; const existing = parseControlledAttestation(parseJsonText(await secureReadText(outPath, INPUT_BYTE_LIMITS.attestation), "invalid-existing-attestation-json")); verifyControlledAttestationValue(existing, trustedPublicKey); if (canonicalJson(existing as unknown as JsonValue) !== canonicalJson(attestation as unknown as JsonValue)) throw new ContractError("attestation-output-conflict"); }
}
function assertPublicationWindow(approval: AttestationApproval, report: PrivateForensicReport, publishedAt: string): void {
  const approved = Date.parse(approval.approvedAt); const started = Date.parse(report.scanStartedAt); const finished = Date.parse(report.scanFinishedAt); const published = Date.parse(publishedAt); const expires = Date.parse(approval.expiresAt); if (!(approved <= started && started <= finished && finished <= published && published <= expires)) throw new ContractError("approval-publication-window-invalid");
}

export async function createControlledAttestation(options: CreateAttestationOptions): Promise<ControlledAttestation> {
  assertNoDirectoryContainment([
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "manifest-root", rightPath: path.dirname(options.manifestPath) },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "manifest", rightPath: options.manifestPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "subject-lock", rightPath: options.subjectLockPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "scope-lock", rightPath: options.scopeLockPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "approval", rightPath: options.approvalPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "authority-public-key", rightPath: options.approvalAuthorityPublicKeyPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "witness-private-key", rightPath: options.witnessPrivateKeyPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "attestation-output", rightPath: options.outPath },
    ...(options.privateReportPath === undefined ? [] : [{ leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "private-report", rightPath: options.privateReportPath }]),
  ]);
  await assertNoPathAliases([{ label: "manifest", path: options.manifestPath }, { label: "subject-lock", path: options.subjectLockPath }, { label: "scope-lock", path: options.scopeLockPath }, { label: "approval", path: options.approvalPath }, { label: "approval-public-key", path: options.approvalAuthorityPublicKeyPath }, { label: "witness-private-key", path: options.witnessPrivateKeyPath }, { label: "attestation-output", path: options.outPath, mayBeMissing: true }, ...(options.privateReportPath === undefined ? [] : [{ label: "private-report", path: options.privateReportPath, mayBeMissing: true }])]);
  const subject = await readPrivateContract(options.subjectLockPath, INPUT_BYTE_LIMITS.subjectLock, parseSubjectLock, "invalid-subject-lock-json"); const scope = await readPrivateContract(options.scopeLockPath, INPUT_BYTE_LIMITS.scopeLock, parseScopeLock, "invalid-scope-lock-json"); const approval = await readPrivateContract(options.approvalPath, INPUT_BYTE_LIMITS.approval, parseApproval, "invalid-approval-json");
  const authorityPublicKey = await readPublicKey(options.approvalAuthorityPublicKeyPath); const witnessPrivateKey = await readPrivateKey(options.witnessPrivateKeyPath); const witnessPublicKey = publicKeyFromPrivate(witnessPrivateKey); const state = await readState(options.stateRootPath); if (state.config.witnessKeyId !== keyIdForPublicKey(witnessPublicKey)) throw new ContractError("state-witness-mismatch"); if (approval.signer.keyId === state.config.witnessKeyId) throw new ContractError("role-key-reuse-rejected");
  verifyApproval(approval, authorityPublicKey); assertApprovalBindings(approval, subject, scope, state.config.claimNamespaceId); const approvalDigest = computeApprovalDigest(approval); const claimKey = computeClaimKey(state.config.claimNamespaceId, approvalDigest); const claimPath = path.join(state.claims, claimFileName(claimKey));
  const execution = await executeGate({ manifestPath: options.manifestPath, subjectLockPath: options.subjectLockPath }, scope); await maybeWriteReport(options.privateReportPath, execution.report); if (execution.report.completion !== "complete" || !execution.report.decision.attestationEligible || execution.report.outcome === "incomplete") throw new ContractError("attestation-requires-complete-independent-rescan"); const publishedAt = nowIso(); assertMonotonic(execution.report.scanFinishedAt, publishedAt); assertPublicationWindow(approval, execution.report, publishedAt);
  const unsignedAttestation: Omit<ControlledAttestation, "signature"> = { kind: "holdout-witness-controlled-attestation", schemaVersion: SCHEMA_VERSION, tool: { name: "Holdout Witness", version: TOOL_VERSION }, publishedAt, publicScopeRef: approval.publicScopeRef, publicApprovalRef: approval.publicApprovalRef, verdict: execution.report.outcome, controls: { independentRescan: true, baselineFree: true, waiverFree: true, privateEvidence: true, namespaceClaimed: true }, issuer: { ...identityForKey("witness-issuer", witnessPublicKey), role: "witness-issuer" } };
  const attestation = parseControlledAttestation({ ...unsignedAttestation, signature: signPayload(witnessPrivateKey, "holdout-witness/attestation-signature/v2", attestationSigningPayload(unsignedAttestation)) }); verifyControlledAttestationValue(attestation, witnessPublicKey);
  const unsignedClaim: Omit<PublicationClaim, "signature"> = { kind: "holdout-witness-publication-claim", schemaVersion: SCHEMA_VERSION, sensitivity: "private-publication-claim", claimKey, claimNamespaceId: state.config.claimNamespaceId, approvalDigest, subjectId: subject.subjectId, policyDigest: scope.policyDigest, subjectDigest: scope.subjectDigest, protectedDigest: scope.protectedDigest, scopeLockDigest: scope.scopeLockDigest, publicScopeRef: approval.publicScopeRef, publicApprovalRef: approval.publicApprovalRef, witnessKeyId: state.config.witnessKeyId, attestationDigest: computeAttestationDigest(attestation), attestation, issuer: { ...identityForKey("witness-issuer", witnessPublicKey), role: "witness-issuer" } };
  const claim = parsePublicationClaim({ ...unsignedClaim, signature: signPayload(witnessPrivateKey, "holdout-witness/claim-signature/v2", claimSigningPayload(unsignedClaim)) }); verifyPublicationClaim(claim, witnessPublicKey); assertClaimBindings(claim, approval, subject, scope, state.config.claimNamespaceId); try { await writeJsonCreateOnly(claimPath, claim); } catch (error) { if (error instanceof SecureIoError && error.code === "output-exists") throw new ContractError("approval-already-claimed"); throw error; } await writeAttestationOutput(options.outPath, attestation, witnessPublicKey); return attestation;
}

export async function recoverControlledAttestation(options: RecoverAttestationOptions): Promise<ControlledAttestation> {
  assertNoDirectoryContainment([
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "subject-lock", rightPath: options.subjectLockPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "scope-lock", rightPath: options.scopeLockPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "approval", rightPath: options.approvalPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "authority-public-key", rightPath: options.approvalAuthorityPublicKeyPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "witness-public-key", rightPath: options.witnessPublicKeyPath },
    { leftLabel: "state-root", leftPath: options.stateRootPath, rightLabel: "attestation-output", rightPath: options.outPath },
  ]);
  await assertNoPathAliases([{ label: "subject-lock", path: options.subjectLockPath }, { label: "scope-lock", path: options.scopeLockPath }, { label: "approval", path: options.approvalPath }, { label: "approval-public-key", path: options.approvalAuthorityPublicKeyPath }, { label: "witness-public-key", path: options.witnessPublicKeyPath }, { label: "attestation-output", path: options.outPath, mayBeMissing: true }]);
  const subject = await readPrivateContract(options.subjectLockPath, INPUT_BYTE_LIMITS.subjectLock, parseSubjectLock, "invalid-subject-lock-json"); const scope = await readPrivateContract(options.scopeLockPath, INPUT_BYTE_LIMITS.scopeLock, parseScopeLock, "invalid-scope-lock-json"); const approval = await readPrivateContract(options.approvalPath, INPUT_BYTE_LIMITS.approval, parseApproval, "invalid-approval-json");
  const authorityPublicKey = await readPublicKey(options.approvalAuthorityPublicKeyPath); const witnessPublicKey = await readPublicKey(options.witnessPublicKeyPath); const state = await readState(options.stateRootPath); if (state.config.witnessKeyId !== keyIdForPublicKey(witnessPublicKey)) throw new ContractError("state-witness-mismatch"); if (approval.signer.keyId === state.config.witnessKeyId) throw new ContractError("role-key-reuse-rejected");
  verifyApproval(approval, authorityPublicKey); assertApprovalBindings(approval, subject, scope, state.config.claimNamespaceId); const approvalDigest = computeApprovalDigest(approval); const claimKey = computeClaimKey(state.config.claimNamespaceId, approvalDigest); const preparedClaim = await preparePrivateClaimForRead(path.join(state.claims, claimFileName(claimKey))); const claim = await readPrivateContract(preparedClaim.path, INPUT_BYTE_LIMITS.claim, parsePublicationClaim, "invalid-publication-claim-json", preparedClaim.residualPath === undefined ? 1n : 2n); verifyPublicationClaim(claim, witnessPublicKey); assertClaimBindings(claim, approval, subject, scope, state.config.claimNamespaceId); if (path.basename(preparedClaim.path) !== claimFileName(claim.claimKey) || claim.witnessKeyId !== state.config.witnessKeyId) throw new ContractError("claim-state-binding-mismatch"); const published = Date.parse(claim.attestation.publishedAt); if (published < Date.parse(approval.approvedAt) || published > Date.parse(approval.expiresAt)) throw new ContractError("approval-publication-window-invalid"); await finalizePrivateClaimRead(preparedClaim.path, preparedClaim.residualPath); await writeAttestationOutput(options.outPath, claim.attestation, witnessPublicKey); return claim.attestation;
}

export async function verifyControlledAttestation(options: VerifyAttestationOptions): Promise<ControlledAttestation> {
  await assertNoPathAliases([{ label: "attestation", path: options.attestationPath }, { label: "witness-public-key", path: options.witnessPublicKeyPath }]); const attestation = parseControlledAttestation(parseJsonText(await secureReadText(options.attestationPath, INPUT_BYTE_LIMITS.attestation), "invalid-attestation-json")); verifyControlledAttestationValue(attestation, await readPublicKey(options.witnessPublicKeyPath)); return attestation;
}
