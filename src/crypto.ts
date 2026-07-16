import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import type { JsonValue, KeyId, KeyRole, SigningIdentity } from "./types.js";
import { canonicalJson } from "./json.js";

export class CryptoContractError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "CryptoContractError";
  }
}

function assertEd25519(key: KeyObject, expected: "private" | "public"): void {
  if (key.type !== expected || key.asymmetricKeyType !== "ed25519") throw new CryptoContractError(`invalid-ed25519-${expected}-key`);
}

export function generatePemKeyPair(): { privateKeyPem: string; publicKeyPem: string; keyId: KeyId } {
  const pair = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const publicKey = loadPublicKey(pair.publicKey);
  return { privateKeyPem: pair.privateKey, publicKeyPem: pair.publicKey, keyId: keyIdForPublicKey(publicKey) };
}

export function loadPrivateKey(pem: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: pem, format: "pem" });
  } catch {
    throw new CryptoContractError("invalid-private-key-pem");
  }
  assertEd25519(key, "private");
  return key;
}

export function loadPublicKey(pem: string): KeyObject {
  const normalized = pem.trim();
  if (!normalized.startsWith("-----BEGIN PUBLIC KEY-----") || !normalized.endsWith("-----END PUBLIC KEY-----")) throw new CryptoContractError("invalid-public-key-pem");
  let key: KeyObject;
  try {
    key = createPublicKey({ key: pem, format: "pem" });
  } catch {
    throw new CryptoContractError("invalid-public-key-pem");
  }
  assertEd25519(key, "public");
  return key;
}

export function publicKeyFromPrivate(privateKey: KeyObject): KeyObject {
  assertEd25519(privateKey, "private");
  const publicKey = createPublicKey(privateKey);
  assertEd25519(publicKey, "public");
  return publicKey;
}

export function keyIdForPublicKey(publicKey: KeyObject): KeyId {
  assertEd25519(publicKey, "public");
  const der = publicKey.export({ type: "spki", format: "der" });
  return `hwk1-${createHash("sha256").update(der).digest("hex")}`;
}

export function identityForKey(role: KeyRole, publicKey: KeyObject): SigningIdentity {
  return { keyId: keyIdForPublicKey(publicKey), role, algorithm: "Ed25519" };
}

function signingBytes(domain: `holdout-witness/${string}/v2`, payload: JsonValue): Buffer {
  return Buffer.from(canonicalJson([domain, payload]), "utf8");
}

export function signPayload(privateKey: KeyObject, domain: `holdout-witness/${string}/v2`, payload: JsonValue): string {
  assertEd25519(privateKey, "private");
  return cryptoSign(null, signingBytes(domain, payload), privateKey).toString("base64");
}

export function verifyPayload(publicKey: KeyObject, domain: `holdout-witness/${string}/v2`, payload: JsonValue, signature: string): boolean {
  assertEd25519(publicKey, "public");
  if (!isCanonicalEd25519Signature(signature)) return false;
  return cryptoVerify(null, signingBytes(domain, payload), publicKey, Buffer.from(signature, "base64"));
}

export function isCanonicalEd25519Signature(signature: unknown): signature is string {
  if (typeof signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
  const decoded = Buffer.from(signature, "base64");
  return decoded.length === 64 && decoded.toString("base64") === signature;
}