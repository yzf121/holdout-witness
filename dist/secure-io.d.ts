import type { Digest, JsonRecord } from "./types.js";
export declare class SecureIoError extends Error {
    readonly code: string;
    constructor(code: string);
}
interface Identity {
    dev: string;
    ino: string;
    size: number;
    mtimeMs: string;
    ctimeMs: string;
    mtimeNs: string;
    ctimeNs: string;
    nlink: string | null;
}
export interface JsonlProjectionResult<T> {
    projected: T[];
    bytes: number;
    records: number;
    digest: Digest;
    projectedBytes: number;
    projectionWorkBytes: number;
    issue?: {
        code: string;
        recordOrdinal: number | null;
        pointer: string | null;
    };
    identity?: Identity;
    realPath?: string;
}
export interface ProjectionBudget {
    readonly remainingProjectedBytes: number;
    readonly remainingProjectionWorkBytes: number;
    consumeProjectedBytes(bytes: number): boolean;
    consumeProjectionWorkBytes(bytes: number): boolean;
}
export declare function secureReadBuffer(filePath: string, maxBytes: number): Promise<Buffer>;
export declare function secureReadText(filePath: string, maxBytes: number): Promise<string>;
export declare function secureReadPrivateBuffer(filePath: string, maxBytes: number, expectedLinks?: bigint): Promise<Buffer>;
export declare function secureReadPrivateText(filePath: string, maxBytes: number, expectedLinks?: bigint): Promise<string>;
export declare function manifestRoot(manifestPath: string): Promise<string>;
export declare function secureReadJsonlProjected<T>(root: string, relativePath: string, limits: {
    maxRecords: number;
    maxLineBytes: number;
    maxFileBytes: number;
    maxProjectedBytes: number;
    maxProjectionWorkBytes: number;
}, projector: (record: JsonRecord, ordinal: number, budget: ProjectionBudget) => {
    value?: T;
    issue?: {
        code: string;
        pointer: string | null;
    };
}): Promise<JsonlProjectionResult<T>>;
export declare function writeBufferCreateOnly(filePath: string, data: Buffer, mode?: number): Promise<void>;
export declare function writeJsonCreateOnly(filePath: string, value: unknown, mode?: number): Promise<void>;
export declare function ensurePrivateDirectoryCreateOnly(directoryPath: string): Promise<string>;
export declare function ensureExistingPrivateDirectory(directoryPath: string): Promise<string>;
export declare function ensureExistingPrivateFile(filePath: string): Promise<string>;
export declare function listClaimFiles(directoryPath: string): Promise<string[]>;
export declare function preparePrivateClaimForRead(claimPath: string): Promise<{
    path: string;
    residualPath?: string;
}>;
export declare function finalizePrivateClaimRead(claimPath: string, residualPath: string | undefined): Promise<void>;
export declare function fileIdentity(filePath: string): Promise<{
    realPath: string;
    dev: string;
    ino: string;
}>;
export declare function securePathExists(filePath: string): Promise<boolean>;
export declare function pathsOverlap(left: string, right: string): boolean;
export declare function assertNoDirectoryContainment(entries: Array<{
    leftLabel: string;
    leftPath: string;
    rightLabel: string;
    rightPath: string;
}>): void;
export declare function assertNoPathAliases(paths: Array<{
    label: string;
    path: string;
    mayBeMissing?: boolean;
}>): Promise<void>;
export {};
//# sourceMappingURL=secure-io.d.ts.map