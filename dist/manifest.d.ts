import type { AttestationApproval, ControlledAttestation, Limits, Manifest, PrivateBaseline, PrivateForensicReport, PrivateWaiverSet, PublicationClaim, ScopeLock, StateConfig, SubjectLock } from "./types.js";
import type { KeyObject } from "node:crypto";
export declare const INPUT_BYTE_LIMITS: {
    readonly manifest: number;
    readonly subjectLock: number;
    readonly scopeLock: number;
    readonly baseline: number;
    readonly waivers: number;
    readonly approval: number;
    readonly report: number;
    readonly attestation: number;
    readonly stateConfig: number;
    readonly claim: number;
    readonly pem: number;
};
export declare const HARD_MAXIMA: Limits;
export declare const MAX_APPROVAL_LIFETIME_MS: number;
export declare class ContractError extends Error {
    readonly code: string;
    constructor(code: string);
}
export declare function parseJsonText(text: string, code: string): unknown;
export declare function parseManifest(value: unknown): Manifest;
export declare function parseSubjectLock(value: unknown): SubjectLock;
export declare function parseScopeLock(value: unknown): ScopeLock;
export declare function parseApproval(value: unknown): AttestationApproval;
export declare function verifyApproval(approval: AttestationApproval, trustedPublicKey: KeyObject): void;
export declare function parseControlledAttestation(value: unknown): ControlledAttestation;
export declare function verifyControlledAttestationValue(attestation: ControlledAttestation, trustedPublicKey: KeyObject): void;
export declare function parseStateConfig(value: unknown): StateConfig;
export declare function parsePublicationClaim(value: unknown): PublicationClaim;
export declare function verifyPublicationClaim(claim: PublicationClaim, trustedPublicKey: KeyObject): void;
export declare function parsePrivateReport(value: unknown): PrivateForensicReport;
export declare function parsePrivateBaseline(value: unknown): PrivateBaseline;
export declare function parsePrivateWaivers(value: unknown): PrivateWaiverSet;
export declare function assertApprovalBindings(approval: AttestationApproval, subject: SubjectLock, scope: ScopeLock, namespace: string): void;
export declare function assertClaimBindings(claim: PublicationClaim, approval: AttestationApproval, subject: SubjectLock, scope: ScopeLock, namespace: string): void;
//# sourceMappingURL=manifest.d.ts.map