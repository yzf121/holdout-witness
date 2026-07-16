import type { ControlledAttestation, GateSummary } from "./types.js";
/** Strictly parses structure only. This does not establish trust. */
export declare function parseControlledAttestationStructure(value: unknown): ControlledAttestation;
/** Verifies structure and Ed25519 signature against a caller-supplied trust root. */
export declare function verifyControlledAttestationObject(value: unknown, trustedPublicKeyPem: string): ControlledAttestation;
export declare function isGateSummary(value: unknown): value is GateSummary;
//# sourceMappingURL=guards.d.ts.map