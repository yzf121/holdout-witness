import { type KeyObject } from "node:crypto";
import type { JsonValue, KeyId, KeyRole, SigningIdentity } from "./types.js";
export declare class CryptoContractError extends Error {
    readonly code: string;
    constructor(code: string);
}
export declare function generatePemKeyPair(): {
    privateKeyPem: string;
    publicKeyPem: string;
    keyId: KeyId;
};
export declare function loadPrivateKey(pem: string): KeyObject;
export declare function loadPublicKey(pem: string): KeyObject;
export declare function publicKeyFromPrivate(privateKey: KeyObject): KeyObject;
export declare function keyIdForPublicKey(publicKey: KeyObject): KeyId;
export declare function identityForKey(role: KeyRole, publicKey: KeyObject): SigningIdentity;
export declare function signPayload(privateKey: KeyObject, domain: `holdout-witness/${string}/v2`, payload: JsonValue): string;
export declare function verifyPayload(publicKey: KeyObject, domain: `holdout-witness/${string}/v2`, payload: JsonValue, signature: string): boolean;
export declare function isCanonicalEd25519Signature(signature: unknown): signature is string;
//# sourceMappingURL=crypto.d.ts.map