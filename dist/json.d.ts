import { type Digest, type JsonValue } from "./types.js";
export declare function isJsonObject(value: unknown): value is Record<string, unknown>;
export interface StrictJsonLimits {
    maxDepth: number;
    maxNodes: number;
}
export declare function parseStrictJson(text: string, limits?: StrictJsonLimits): JsonValue;
export declare function compareCodeUnits(left: string, right: string): number;
export declare function canonicalJson(value: JsonValue): string;
export declare function digestDomain(domain: `holdout-witness/${string}/v2`, payload: JsonValue): Digest;
export declare function validatePointer(pointer: string): boolean;
export declare function resolvePointer(document: JsonValue, pointer: string): JsonValue | undefined;
export declare function assertNormalizationRuntime(runtime?: {
    node: string;
    unicode?: string;
}): void;
export declare function normalizeTextV1(value: string): string;
export declare function diceBigramPermille(left: string, right: string): number;
//# sourceMappingURL=json.d.ts.map