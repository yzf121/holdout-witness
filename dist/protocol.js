import { NORMALIZATION_RUNTIME, } from "./types.js";
import { assertNormalizationRuntime, digestDomain } from "./json.js";
function snapshotsPayload(snapshots) {
    return snapshots.map((snapshot) => [snapshot.artifactId, snapshot.digest, snapshot.bytes, snapshot.records]);
}
export function computePolicyDigest(manifest) {
    assertNormalizationRuntime();
    return digestDomain("holdout-witness/policy/v2", { manifest: manifest, normalizationRuntime: NORMALIZATION_RUNTIME });
}
export function computeSubjectDigest(subjectId, snapshots) {
    return digestDomain("holdout-witness/subject-lock/v2", [subjectId, snapshotsPayload(snapshots)]);
}
export function computeProtectedDigest(snapshots) {
    return digestDomain("holdout-witness/protected-artifacts/v2", snapshotsPayload(snapshots));
}
export function computeScopeLockDigest(value) {
    return digestDomain("holdout-witness/scope-lock/v2", value);
}
export function approvalSigningPayload(approval) {
    return approval;
}
export function computeApprovalDigest(approval) {
    return digestDomain("holdout-witness/signed-approval/v2", approval);
}
export function attestationSigningPayload(attestation) {
    return attestation;
}
export function computeAttestationDigest(attestation) {
    return digestDomain("holdout-witness/controlled-attestation/v2", attestation);
}
export function computeClaimKey(claimNamespaceId, approvalDigest) {
    return digestDomain("holdout-witness/claim-key/v2", [claimNamespaceId, approvalDigest]);
}
export function computeFindingFingerprint(value) {
    const digest = digestDomain("holdout-witness/private-finding/v2", value);
    return `hwf2-${digest.slice("sha256:".length)}`;
}
export function claimSigningPayload(claim) {
    return claim;
}
export function subjectLockMatches(left, right) {
    return left.subjectId === right.subjectId && left.policyDigest === right.policyDigest && left.subjectDigest === right.subjectDigest;
}
//# sourceMappingURL=protocol.js.map