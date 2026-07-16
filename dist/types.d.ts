export declare const SCHEMA_VERSION: "2.0.0";
export declare const TOOL_VERSION: "2.0.0";
export declare const NORMALIZATION_RUNTIME: {
    readonly nodeMajor: 24;
    readonly unicodeVersion: "17.0";
};
export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | {
    [key: string]: JsonValue;
};
export type JsonRecord = {
    [key: string]: JsonValue;
};
export type Digest = `sha256:${string}`;
export type FindingFingerprint = `hwf2-${string}`;
export type KeyId = `hwk1-${string}`;
export type KeyRole = "approval-authority" | "witness-issuer";
export type SignatureAlgorithm = "Ed25519";
export interface ArtifactSpec {
    id: string;
    role: "exposure" | "protected";
    path: string;
    format: "jsonl";
}
interface CheckBase {
    id: string;
}
export interface ExactProjectionCheck extends CheckBase {
    kind: "exact-projection";
    exposurePointers: string[];
    protectedPointers: string[];
}
export interface NormalizedOverlapCheck extends CheckBase {
    kind: "normalized-overlap";
    version: "text-v1";
    exposurePointers: string[];
    protectedPointers: string[];
}
export interface TypedIdOverlapCheck extends CheckBase {
    kind: "typed-id-overlap";
    valueType: "string" | "integer";
    exposurePointer: string;
    protectedPointer: string;
}
export interface AnswerLeakageCheck extends CheckBase {
    kind: "answer-leakage";
    version: "text-v1";
    exposureFieldPointer: string;
    protectedTargetPointer: string;
}
export interface NearMatchCheck extends CheckBase {
    kind: "near-match";
    version: "dice-bigram-v1";
    thresholdPermille: number;
    minimumNormalizedLength: number;
    exposurePointer: string;
    protectedPointer: string;
}
export type CheckSpec = ExactProjectionCheck | NormalizedOverlapCheck | TypedIdOverlapCheck | AnswerLeakageCheck | NearMatchCheck;
export interface EdgeSpec {
    id: string;
    from: string;
    to: string;
    checks: CheckSpec[];
}
export interface Limits {
    maxFiles: number;
    maxRecordsPerFile: number;
    maxLineBytes: number;
    maxTotalBytes: number;
    maxProjectedBytes: number;
    maxProjectionWorkBytes: number;
    maxComparisonWorkBytes: number;
    maxCandidates: number;
    maxFindings: number;
    maxEvidenceBytes: number;
}
export interface Manifest {
    kind: "holdout-witness-manifest";
    schemaVersion: typeof SCHEMA_VERSION;
    artifacts: ArtifactSpec[];
    edges: EdgeSpec[];
    limits: Limits;
}
export interface ArtifactSnapshot {
    artifactId: string;
    digest: Digest;
    bytes: number;
    records: number;
}
export interface SubjectLock {
    kind: "holdout-witness-subject-lock";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-subject-lock";
    subjectId: string;
    policyDigest: Digest;
    subjectDigest: Digest;
    artifacts: ArtifactSnapshot[];
}
export interface ScopeLock {
    kind: "holdout-witness-scope-lock";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-scope-lock";
    subjectId: string;
    policyDigest: Digest;
    subjectDigest: Digest;
    protectedDigest: Digest;
    scopeLockDigest: Digest;
    exposureArtifacts: ArtifactSnapshot[];
    protectedArtifacts: ArtifactSnapshot[];
}
export type FindingRule = "exact-projection-overlap" | "normalized-overlap-v1" | "typed-id-overlap" | "protected-target-in-exposure-field" | "near-match-advisory-v1";
export interface PrivateCoordinates {
    artifactId: string;
    recordOrdinal: number;
    pointers: string[];
}
export interface PrivateFinding {
    fingerprint: FindingFingerprint;
    ruleId: FindingRule;
    edgeId: string;
    checkId: string;
    severity: "blocking" | "advisory";
    approximate: boolean;
    exposure: PrivateCoordinates;
    protected: PrivateCoordinates;
    baselineStatus: "new" | "unchanged";
    waived: boolean;
    evidence: {
        exposureProjection: JsonValue[];
        protectedProjection: JsonValue[];
        similarityPermille: number | null;
    };
}
export interface IncompleteReason {
    code: string;
    artifactId: string | null;
    recordOrdinal: number | null;
    pointer: string | null;
}
export interface PrivateForensicReport {
    kind: "holdout-witness-private-forensic-report";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-forensic";
    tool: {
        name: "Holdout Witness";
        version: typeof TOOL_VERSION;
    };
    scanStartedAt: string;
    scanFinishedAt: string;
    scope: {
        policyDigest: Digest;
        subjectDigest: Digest;
        protectedDigest: Digest;
        scopeLockDigest: Digest;
        subjectId: string | null;
        frozen: boolean;
    };
    completion: "complete" | "incomplete";
    outcome: "pass" | "fail" | "incomplete";
    exitCode: 0 | 1 | 3;
    coverage: {
        artifactsDeclared: number;
        artifactsRead: number;
        recordsRead: number;
        eligibleCandidates: number;
        candidatesEvaluated: number;
    };
    resources: {
        bytesRead: number;
        projectedBytes: number;
        projectionWorkBytes: number;
        comparisonWorkBytes: number;
        evidenceBytes: number;
        limits: Limits;
    };
    baseline: {
        used: boolean;
        matchingScope: boolean;
        new: number;
        unchanged: number;
        resolved: number;
    };
    waivers: {
        used: boolean;
        applied: number;
        expired: number;
        unused: number;
    };
    decision: {
        blockingFindings: number;
        advisoryFindings: number;
        baselineIndependent: true;
        authoritativeFindings: boolean;
        attestationEligible: boolean;
    };
    incompleteReasons: IncompleteReason[];
    findings: PrivateFinding[];
}
export interface PrivateBaseline {
    kind: "holdout-witness-private-baseline";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-baseline";
    policyDigest: Digest;
    subjectDigest: Digest;
    protectedDigest: Digest;
    scopeLockDigest: Digest;
    findingFingerprints: FindingFingerprint[];
}
export interface PrivateWaiverEntry {
    findingFingerprint: FindingFingerprint;
    subjectDigest: Digest;
    policyDigest: Digest;
    protectedDigest: Digest;
    scopeLockDigest: Digest;
    owner: string;
    reason: string;
    ticket: string;
    createdAt: string;
    expiresAt: string;
}
export interface PrivateWaiverSet {
    kind: "holdout-witness-locally-trusted-private-waiver-set";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "locally-trusted-private-waivers";
    waivers: PrivateWaiverEntry[];
}
export interface SigningIdentity {
    keyId: KeyId;
    role: KeyRole;
    algorithm: SignatureAlgorithm;
}
export interface AttestationApproval {
    kind: "holdout-witness-attestation-approval";
    schemaVersion: typeof SCHEMA_VERSION;
    tool: {
        name: "Holdout Witness";
        version: typeof TOOL_VERSION;
    };
    approvalId: string;
    subjectId: string;
    policyDigest: Digest;
    subjectDigest: Digest;
    protectedDigest: Digest;
    scopeLockDigest: Digest;
    claimNamespaceId: string;
    publicScopeRef: string;
    publicApprovalRef: string;
    approvedAt: string;
    expiresAt: string;
    nonAdaptiveDeclared: true;
    publishBothOutcomes: true;
    signer: SigningIdentity & {
        role: "approval-authority";
    };
    signature: string;
}
export interface ControlledAttestation {
    kind: "holdout-witness-controlled-attestation";
    schemaVersion: typeof SCHEMA_VERSION;
    tool: {
        name: "Holdout Witness";
        version: typeof TOOL_VERSION;
    };
    publishedAt: string;
    publicScopeRef: string;
    publicApprovalRef: string;
    verdict: "pass" | "fail";
    controls: {
        independentRescan: true;
        baselineFree: true;
        waiverFree: true;
        privateEvidence: true;
        namespaceClaimed: true;
    };
    issuer: SigningIdentity & {
        role: "witness-issuer";
    };
    signature: string;
}
export interface StateConfig {
    kind: "holdout-witness-state-config";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-state-config";
    claimNamespaceId: string;
    witnessKeyId: KeyId;
}
export interface PublicationClaim {
    kind: "holdout-witness-publication-claim";
    schemaVersion: typeof SCHEMA_VERSION;
    sensitivity: "private-publication-claim";
    claimKey: Digest;
    claimNamespaceId: string;
    approvalDigest: Digest;
    subjectId: string;
    policyDigest: Digest;
    subjectDigest: Digest;
    protectedDigest: Digest;
    scopeLockDigest: Digest;
    publicScopeRef: string;
    publicApprovalRef: string;
    witnessKeyId: KeyId;
    attestationDigest: Digest;
    attestation: ControlledAttestation;
    issuer: SigningIdentity & {
        role: "witness-issuer";
    };
    signature: string;
}
export interface GateSummary {
    completion: "complete" | "incomplete";
    outcome: "pass" | "fail" | "incomplete";
    exitCode: 0 | 1 | 3;
}
export interface GenerateKeyPairOptions {
    role: KeyRole;
    privateKeyPath: string;
    publicKeyPath: string;
}
export interface FreezeSubjectOptions {
    manifestPath: string;
    subjectId: string;
    outPath: string;
}
export interface ComputeScopeLockOptions {
    manifestPath: string;
    subjectLockPath: string;
    outPath: string;
}
export interface CreateApprovalOptions {
    manifestPath: string;
    subjectLockPath: string;
    scopeLockPath: string;
    approvalId: string;
    claimNamespaceId: string;
    authorityPrivateKeyPath: string;
    outPath: string;
    expiresAt?: string;
}
export interface InitializeStateOptions {
    rootPath: string;
    claimNamespaceId: string;
    witnessPublicKeyPath: string;
}
export interface RunGateOptions {
    manifestPath: string;
    subjectLockPath?: string;
    baselinePath?: string;
    waiverPath?: string;
    privateReportPath?: string;
}
export interface CreateBaselineOptions {
    manifestPath: string;
    subjectLockPath: string;
    outPath: string;
}
export interface CreateAttestationOptions {
    manifestPath: string;
    subjectLockPath: string;
    scopeLockPath: string;
    approvalPath: string;
    approvalAuthorityPublicKeyPath: string;
    witnessPrivateKeyPath: string;
    stateRootPath: string;
    outPath: string;
    privateReportPath?: string;
}
export interface RecoverAttestationOptions {
    subjectLockPath: string;
    scopeLockPath: string;
    approvalPath: string;
    approvalAuthorityPublicKeyPath: string;
    witnessPublicKeyPath: string;
    stateRootPath: string;
    outPath: string;
}
export interface VerifyAttestationOptions {
    attestationPath: string;
    witnessPublicKeyPath: string;
}
export {};
//# sourceMappingURL=types.d.ts.map