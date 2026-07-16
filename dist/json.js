import { createHash } from "node:crypto";
import { NORMALIZATION_RUNTIME } from "./types.js";
export function isJsonObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
function rejectLoneSurrogates(value) {
    for (let index = 0; index < value.length; index += 1) {
        const code = value.charCodeAt(index);
        if (code >= 0xd800 && code <= 0xdbff) {
            const next = value.charCodeAt(index + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff))
                throw new Error("lone-surrogate");
            index += 1;
        }
        else if (code >= 0xdc00 && code <= 0xdfff) {
            throw new Error("lone-surrogate");
        }
    }
}
const DEFAULT_STRICT_JSON_LIMITS = { maxDepth: 128, maxNodes: 1_000_000 };
class StrictJsonParser {
    text;
    limits;
    index = 0;
    nodes = 0;
    constructor(text, limits) {
        this.text = text;
        this.limits = limits;
    }
    parse() {
        this.skipWhitespace();
        const value = this.parseValue(0);
        this.skipWhitespace();
        if (this.index !== this.text.length)
            throw new Error("trailing-json-data");
        return value;
    }
    countNode() {
        this.nodes += 1;
        if (this.nodes > this.limits.maxNodes)
            throw new Error("json-node-budget-exceeded");
    }
    parseValue(depth) {
        this.countNode();
        const current = this.text[this.index];
        if (current === "{")
            return this.parseObject(depth + 1);
        if (current === "[")
            return this.parseArray(depth + 1);
        if (current === '"')
            return this.parseString();
        if (current === "t") {
            this.consumeKeyword("true");
            return true;
        }
        if (current === "f") {
            this.consumeKeyword("false");
            return false;
        }
        if (current === "n") {
            this.consumeKeyword("null");
            return null;
        }
        if (current === "-" || (current !== undefined && current >= "0" && current <= "9"))
            return this.parseNumber();
        throw new Error("invalid-json-token");
    }
    parseObject(depth) {
        if (depth > this.limits.maxDepth)
            throw new Error("json-depth-budget-exceeded");
        this.index += 1;
        this.skipWhitespace();
        const output = Object.create(null);
        const keys = new Set();
        if (this.text[this.index] === "}") {
            this.index += 1;
            return output;
        }
        while (true) {
            if (this.text[this.index] !== '"')
                throw new Error("invalid-json-object-key");
            const key = this.parseString();
            this.countNode();
            if (keys.has(key))
                throw new Error("duplicate-json-key");
            keys.add(key);
            this.skipWhitespace();
            if (this.text[this.index] !== ":")
                throw new Error("missing-json-colon");
            this.index += 1;
            this.skipWhitespace();
            Object.defineProperty(output, key, { value: this.parseValue(depth), enumerable: true, configurable: true, writable: true });
            this.skipWhitespace();
            const separator = this.text[this.index];
            if (separator === "}") {
                this.index += 1;
                return output;
            }
            if (separator !== ",")
                throw new Error("invalid-json-object-separator");
            this.index += 1;
            this.skipWhitespace();
        }
    }
    parseArray(depth) {
        if (depth > this.limits.maxDepth)
            throw new Error("json-depth-budget-exceeded");
        this.index += 1;
        this.skipWhitespace();
        const output = [];
        if (this.text[this.index] === "]") {
            this.index += 1;
            return output;
        }
        while (true) {
            output.push(this.parseValue(depth));
            this.skipWhitespace();
            const separator = this.text[this.index];
            if (separator === "]") {
                this.index += 1;
                return output;
            }
            if (separator !== ",")
                throw new Error("invalid-json-array-separator");
            this.index += 1;
            this.skipWhitespace();
        }
    }
    parseString() {
        this.index += 1;
        let output = "";
        while (this.index < this.text.length) {
            const current = this.text.charCodeAt(this.index);
            if (current === 0x22) {
                this.index += 1;
                rejectLoneSurrogates(output);
                return output;
            }
            if (current < 0x20)
                throw new Error("unescaped-json-control");
            if (current !== 0x5c) {
                output += this.text[this.index];
                this.index += 1;
                continue;
            }
            this.index += 1;
            const escaped = this.text[this.index];
            if (escaped === undefined)
                throw new Error("unterminated-json-escape");
            const simple = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
            if (Object.prototype.hasOwnProperty.call(simple, escaped)) {
                output += simple[escaped];
                this.index += 1;
                continue;
            }
            if (escaped !== "u")
                throw new Error("invalid-json-escape");
            const hexadecimal = this.text.slice(this.index + 1, this.index + 5);
            if (!/^[a-fA-F0-9]{4}$/.test(hexadecimal))
                throw new Error("invalid-json-unicode-escape");
            output += String.fromCharCode(Number.parseInt(hexadecimal, 16));
            this.index += 5;
        }
        throw new Error("unterminated-json-string");
    }
    parseNumber() {
        const start = this.index;
        if (this.text[this.index] === "-")
            this.index += 1;
        if (this.text[this.index] === "0") {
            this.index += 1;
            const next = this.text[this.index];
            if (next !== undefined && next >= "0" && next <= "9")
                throw new Error("invalid-json-number");
        }
        else {
            const first = this.text[this.index];
            if (first === undefined || first < "1" || first > "9")
                throw new Error("invalid-json-number");
            while (this.text[this.index] !== undefined && this.text[this.index] >= "0" && this.text[this.index] <= "9")
                this.index += 1;
        }
        if (this.text[this.index] === ".") {
            this.index += 1;
            const firstFraction = this.text[this.index];
            if (firstFraction === undefined || firstFraction < "0" || firstFraction > "9")
                throw new Error("invalid-json-number");
            while (this.text[this.index] !== undefined && this.text[this.index] >= "0" && this.text[this.index] <= "9")
                this.index += 1;
        }
        if (this.text[this.index] === "e" || this.text[this.index] === "E") {
            this.index += 1;
            if (this.text[this.index] === "+" || this.text[this.index] === "-")
                this.index += 1;
            const firstExponent = this.text[this.index];
            if (firstExponent === undefined || firstExponent < "0" || firstExponent > "9")
                throw new Error("invalid-json-number");
            while (this.text[this.index] !== undefined && this.text[this.index] >= "0" && this.text[this.index] <= "9")
                this.index += 1;
        }
        const value = Number(this.text.slice(start, this.index));
        if (!Number.isFinite(value))
            throw new Error("non-finite-json-number");
        if (Number.isInteger(value) && !Number.isSafeInteger(value))
            throw new Error("unsafe-json-integer");
        return value;
    }
    consumeKeyword(keyword) {
        if (this.text.slice(this.index, this.index + keyword.length) !== keyword)
            throw new Error("invalid-json-keyword");
        this.index += keyword.length;
    }
    skipWhitespace() {
        while (this.index < this.text.length) {
            const current = this.text.charCodeAt(this.index);
            if (current !== 0x20 && current !== 0x09 && current !== 0x0a && current !== 0x0d)
                return;
            this.index += 1;
        }
    }
}
export function parseStrictJson(text, limits = DEFAULT_STRICT_JSON_LIMITS) {
    if (!Number.isSafeInteger(limits.maxDepth) || limits.maxDepth < 1 || !Number.isSafeInteger(limits.maxNodes) || limits.maxNodes < 1)
        throw new Error("invalid-json-parser-limits");
    return new StrictJsonParser(text, limits).parse();
}
export function compareCodeUnits(left, right) {
    const length = Math.min(left.length, right.length);
    for (let index = 0; index < length; index += 1) {
        const difference = left.charCodeAt(index) - right.charCodeAt(index);
        if (difference !== 0)
            return difference;
    }
    return left.length - right.length;
}
export function canonicalJson(value) {
    if (value === null)
        return "null";
    if (typeof value === "string") {
        rejectLoneSurrogates(value);
        return JSON.stringify(value);
    }
    if (typeof value === "boolean")
        return value ? "true" : "false";
    if (typeof value === "number") {
        if (!Number.isFinite(value))
            throw new Error("non-finite-json-number");
        if (Number.isInteger(value) && !Number.isSafeInteger(value))
            throw new Error("unsafe-json-integer");
        return JSON.stringify(value);
    }
    if (Array.isArray(value))
        return `[${value.map(canonicalJson).join(",")}]`;
    const keys = Object.keys(value);
    for (const key of keys)
        rejectLoneSurrogates(key);
    return `{${keys.sort(compareCodeUnits).map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}
export function digestDomain(domain, payload) {
    return `sha256:${createHash("sha256").update(canonicalJson([domain, payload])).digest("hex")}`;
}
export function validatePointer(pointer) {
    if (pointer === "")
        return true;
    if (!pointer.startsWith("/"))
        return false;
    for (let index = 0; index < pointer.length; index += 1) {
        if (pointer[index] !== "~")
            continue;
        const escaped = pointer[index + 1];
        if (escaped !== "0" && escaped !== "1")
            return false;
        index += 1;
    }
    return true;
}
export function resolvePointer(document, pointer) {
    if (pointer === "")
        return document;
    let current = document;
    for (const rawToken of pointer.slice(1).split("/")) {
        const token = rawToken.replace(/~1/g, "/").replace(/~0/g, "~");
        if (Array.isArray(current)) {
            if (!/^(0|[1-9][0-9]*)$/.test(token))
                return undefined;
            const index = Number(token);
            if (!Number.isSafeInteger(index) || index >= current.length)
                return undefined;
            current = current[index];
        }
        else {
            if (!isJsonObject(current) || !Object.prototype.hasOwnProperty.call(current, token))
                return undefined;
            current = current[token];
        }
    }
    return current;
}
export function assertNormalizationRuntime(runtime = process.versions) {
    const nodeMajor = Number.parseInt(runtime.node.split(".")[0] ?? "", 10);
    if (nodeMajor !== NORMALIZATION_RUNTIME.nodeMajor || runtime.unicode !== NORMALIZATION_RUNTIME.unicodeVersion)
        throw new Error("unsupported-normalization-runtime");
}
export function normalizeTextV1(value) {
    assertNormalizationRuntime();
    return value.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim().replace(/\s+/g, " ");
}
export function diceBigramPermille(left, right) {
    const leftPoints = [...left];
    const rightPoints = [...right];
    if (leftPoints.length < 2 || rightPoints.length < 2)
        return 0;
    const counts = new Map();
    for (let index = 0; index < leftPoints.length - 1; index += 1) {
        const gram = `${leftPoints[index]}\u0000${leftPoints[index + 1]}`;
        counts.set(gram, (counts.get(gram) ?? 0) + 1);
    }
    let intersection = 0;
    for (let index = 0; index < rightPoints.length - 1; index += 1) {
        const gram = `${rightPoints[index]}\u0000${rightPoints[index + 1]}`;
        const remaining = counts.get(gram) ?? 0;
        if (remaining > 0) {
            intersection += 1;
            counts.set(gram, remaining - 1);
        }
    }
    return Math.floor((2_000 * intersection) / (leftPoints.length + rightPoints.length - 2));
}
//# sourceMappingURL=json.js.map