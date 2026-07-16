import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, } from "node:crypto";
import { canonicalJson } from "./json.js";
export class CryptoContractError extends Error {
    code;
    constructor(code) {
        super(code);
        this.code = code;
        this.name = "CryptoContractError";
    }
}
function assertEd25519(key, expected) {
    if (key.type !== expected || key.asymmetricKeyType !== "ed25519")
        throw new CryptoContractError(`invalid-ed25519-${expected}-key`);
}
export function generatePemKeyPair() {
    const pair = generateKeyPairSync("ed25519", {
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
        publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const publicKey = loadPublicKey(pair.publicKey);
    return { privateKeyPem: pair.privateKey, publicKeyPem: pair.publicKey, keyId: keyIdForPublicKey(publicKey) };
}
export function loadPrivateKey(pem) {
    let key;
    try {
        key = createPrivateKey({ key: pem, format: "pem" });
    }
    catch {
        throw new CryptoContractError("invalid-private-key-pem");
    }
    assertEd25519(key, "private");
    return key;
}
export function loadPublicKey(pem) {
    const normalized = pem.trim();
    if (!normalized.startsWith("-----BEGIN PUBLIC KEY-----") || !normalized.endsWith("-----END PUBLIC KEY-----"))
        throw new CryptoContractError("invalid-public-key-pem");
    let key;
    try {
        key = createPublicKey({ key: pem, format: "pem" });
    }
    catch {
        throw new CryptoContractError("invalid-public-key-pem");
    }
    assertEd25519(key, "public");
    return key;
}
export function publicKeyFromPrivate(privateKey) {
    assertEd25519(privateKey, "private");
    const publicKey = createPublicKey(privateKey);
    assertEd25519(publicKey, "public");
    return publicKey;
}
export function keyIdForPublicKey(publicKey) {
    assertEd25519(publicKey, "public");
    const der = publicKey.export({ type: "spki", format: "der" });
    return `hwk1-${createHash("sha256").update(der).digest("hex")}`;
}
export function identityForKey(role, publicKey) {
    return { keyId: keyIdForPublicKey(publicKey), role, algorithm: "Ed25519" };
}
function signingBytes(domain, payload) {
    return Buffer.from(canonicalJson([domain, payload]), "utf8");
}
export function signPayload(privateKey, domain, payload) {
    assertEd25519(privateKey, "private");
    return cryptoSign(null, signingBytes(domain, payload), privateKey).toString("base64");
}
export function verifyPayload(publicKey, domain, payload, signature) {
    assertEd25519(publicKey, "public");
    if (!isCanonicalEd25519Signature(signature))
        return false;
    return cryptoVerify(null, signingBytes(domain, payload), publicKey, Buffer.from(signature, "base64"));
}
export function isCanonicalEd25519Signature(signature) {
    if (typeof signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(signature))
        return false;
    const decoded = Buffer.from(signature, "base64");
    return decoded.length === 64 && decoded.toString("base64") === signature;
}
//# sourceMappingURL=crypto.js.map