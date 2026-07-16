import type { ControlledAttestation, GateSummary } from "./types.js";
import { parseControlledAttestation, verifyControlledAttestationValue } from "./manifest.js";
import { loadPublicKey } from "./crypto.js";

/** Strictly parses structure only. This does not establish trust. */
export function parseControlledAttestationStructure(value: unknown): ControlledAttestation {
  return parseControlledAttestation(value);
}

/** Verifies structure and Ed25519 signature against a caller-supplied trust root. */
export function verifyControlledAttestationObject(value: unknown, trustedPublicKeyPem: string): ControlledAttestation {
  const attestation = parseControlledAttestation(value);
  verifyControlledAttestationValue(attestation, loadPublicKey(trustedPublicKeyPem));
  return attestation;
}

export function isGateSummary(value: unknown): value is GateSummary {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  const keys = Object.keys(item).sort();
  if (keys.join(",") !== "completion,exitCode,outcome") return false;
  return (item.completion === "incomplete" && item.outcome === "incomplete" && item.exitCode === 3) ||
    (item.completion === "complete" && item.outcome === "pass" && item.exitCode === 0) ||
    (item.completion === "complete" && item.outcome === "fail" && item.exitCode === 1);
}
