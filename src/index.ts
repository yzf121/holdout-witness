export {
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
export { canonicalJson, compareCodeUnits, digestDomain } from "./json.js";
export { parseControlledAttestationStructure, verifyControlledAttestationObject, isGateSummary } from "./guards.js";
export { parseManifest } from "./manifest.js";
export { ContractError } from "./manifest.js";
export { CryptoContractError } from "./crypto.js";
export { SecureIoError } from "./secure-io.js";
export { NORMALIZATION_RUNTIME, TOOL_VERSION } from "./types.js";
export type {
  AttestationApproval,
  ComputeScopeLockOptions,
  ControlledAttestation,
  CreateApprovalOptions,
  CreateAttestationOptions,
  CreateBaselineOptions,
  FreezeSubjectOptions,
  GateSummary,
  GenerateKeyPairOptions,
  InitializeStateOptions,
  CheckSpec,
  Limits,
  Manifest,
  PrivateBaseline,
  PrivateForensicReport,
  PrivateWaiverSet,
  PublicationClaim,
  RecoverAttestationOptions,
  RunGateOptions,
  ScopeLock,
  StateConfig,
  SubjectLock,
  VerifyAttestationOptions,
} from "./types.js";
