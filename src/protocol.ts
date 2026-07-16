import {
  NORMALIZATION_RUNTIME,
  type
  ArtifactSnapshot,
  AttestationApproval,
  ControlledAttestation,
  Digest,
  FindingFingerprint,
  FindingRule,
  JsonValue,
  Manifest,
  PublicationClaim,
  ScopeLock,
  SubjectLock,
} from "./types.js";
import { assertNormalizationRuntime, digestDomain } from "./json.js";

function snapshotsPayload(snapshots: ArtifactSnapshot[]): JsonValue {
  return snapshots.map((snapshot) => [snapshot.artifactId, snapshot.digest, snapshot.bytes, snapshot.records]);
}

export function computePolicyDigest(manifest: Manifest): Digest {
  assertNormalizationRuntime();
  return digestDomain("holdout-witness/policy/v2", { manifest: manifest as unknown as JsonValue, normalizationRuntime: NORMALIZATION_RUNTIME });
}

export function computeSubjectDigest(subjectId: string, snapshots: ArtifactSnapshot[]): Digest {
  return digestDomain("holdout-witness/subject-lock/v2", [subjectId, snapshotsPayload(snapshots)]);
}

export function computeProtectedDigest(snapshots: ArtifactSnapshot[]): Digest {
  return digestDomain("holdout-witness/protected-artifacts/v2", snapshotsPayload(snapshots));
}

export function computeScopeLockDigest(value: Omit<ScopeLock, "kind" | "schemaVersion" | "sensitivity" | "scopeLockDigest">): Digest {
  return digestDomain("holdout-witness/scope-lock/v2", value as unknown as JsonValue);
}

export function approvalSigningPayload(approval: Omit<AttestationApproval, "signature">): JsonValue {
  return approval as unknown as JsonValue;
}

export function computeApprovalDigest(approval: AttestationApproval): Digest {
  return digestDomain("holdout-witness/signed-approval/v2", approval as unknown as JsonValue);
}

export function attestationSigningPayload(attestation: Omit<ControlledAttestation, "signature">): JsonValue {
  return attestation as unknown as JsonValue;
}

export function computeAttestationDigest(attestation: ControlledAttestation): Digest {
  return digestDomain("holdout-witness/controlled-attestation/v2", attestation as unknown as JsonValue);
}

export function computeClaimKey(claimNamespaceId: string, approvalDigest: Digest): Digest {
  return digestDomain("holdout-witness/claim-key/v2", [claimNamespaceId, approvalDigest]);
}

export function computeFindingFingerprint(value: {
  subjectId: string | null;
  policyDigest: Digest;
  subjectDigest: Digest;
  protectedDigest: Digest;
  scopeLockDigest: Digest;
  ruleId: FindingRule;
  edgeId: string;
  checkId: string;
  exposureArtifactId: string;
  exposureOrdinal: number;
  exposurePointers: string[];
  protectedArtifactId: string;
  protectedOrdinal: number;
  protectedPointers: string[];
  exposureProjection: JsonValue[];
  protectedProjection: JsonValue[];
  similarityPermille: number | null;
}): FindingFingerprint {
  const digest = digestDomain("holdout-witness/private-finding/v2", value as unknown as JsonValue);
  return `hwf2-${digest.slice("sha256:".length)}`;
}

export function claimSigningPayload(claim: Omit<PublicationClaim, "signature">): JsonValue {
  return claim as unknown as JsonValue;
}

export function subjectLockMatches(left: SubjectLock, right: SubjectLock): boolean {
  return left.subjectId === right.subjectId && left.policyDigest === right.policyDigest && left.subjectDigest === right.subjectDigest;
}