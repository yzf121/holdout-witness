import { type AttestationApproval, type ComputeScopeLockOptions, type ControlledAttestation, type CreateApprovalOptions, type CreateAttestationOptions, type CreateBaselineOptions, type FreezeSubjectOptions, type GateSummary, type GenerateKeyPairOptions, type InitializeStateOptions, type PrivateBaseline, type RecoverAttestationOptions, type RunGateOptions, type ScopeLock, type StateConfig, type SubjectLock, type VerifyAttestationOptions } from "./types.js";
export declare function generateKeyPair(options: GenerateKeyPairOptions): Promise<{
    keyId: string;
    role: GenerateKeyPairOptions["role"];
}>;
export declare function freezeSubject(options: FreezeSubjectOptions): Promise<SubjectLock>;
export declare function computeScopeLock(options: ComputeScopeLockOptions): Promise<ScopeLock>;
export declare function createApproval(options: CreateApprovalOptions): Promise<AttestationApproval>;
export declare function initializeState(options: InitializeStateOptions): Promise<StateConfig>;
export declare function runGate(options: RunGateOptions): Promise<GateSummary>;
export declare function createBaseline(options: CreateBaselineOptions): Promise<PrivateBaseline>;
export declare function createControlledAttestation(options: CreateAttestationOptions): Promise<ControlledAttestation>;
export declare function recoverControlledAttestation(options: RecoverAttestationOptions): Promise<ControlledAttestation>;
export declare function verifyControlledAttestation(options: VerifyAttestationOptions): Promise<ControlledAttestation>;
//# sourceMappingURL=analyzer.d.ts.map