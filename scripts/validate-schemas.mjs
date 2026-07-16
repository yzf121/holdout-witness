import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import { parseApproval, parseControlledAttestation, parseManifest, parsePrivateBaseline, parsePrivateReport, parsePrivateWaivers, parsePublicationClaim, parseScopeLock, parseStateConfig, parseSubjectLock } from "../dist/manifest.js";

const root = path.resolve(import.meta.dirname, "..");
const schemaDirectory = path.join(root, "schemas");
const expectedFiles = [
  "attestation-approval.schema.json",
  "controlled-attestation.schema.json",
  "manifest.schema.json",
  "private-baseline.schema.json",
  "private-forensic-report.schema.json",
  "private-waivers.schema.json",
  "publication-claim.schema.json",
  "scope-lock.schema.json",
  "state-config.schema.json",
  "subject-lock.schema.json",
];
const forbiddenFiles = new Set(["baseline.schema.json", "receipt.schema.json", "waivers.schema.json"]);
const failures = [];
const schemas = new Map();
const authoritativeParsers = new Map([
  ["attestation-approval.schema.json", "parseApproval"],
  ["controlled-attestation.schema.json", "parseControlledAttestation"],
  ["manifest.schema.json", "parseManifest"],
  ["private-baseline.schema.json", "parsePrivateBaseline"],
  ["private-forensic-report.schema.json", "parsePrivateReport"],
  ["private-waivers.schema.json", "parsePrivateWaivers"],
  ["publication-claim.schema.json", "parsePublicationClaim"],
  ["scope-lock.schema.json", "parseScopeLock"],
  ["state-config.schema.json", "parseStateConfig"],
  ["subject-lock.schema.json", "parseSubjectLock"],
]);

function fail(message) {
  failures.push(message);
}

function strictJson(text) {
  let index = 0;
  function whitespace() {
    while (index < text.length && /[\u0009\u000a\u000d\u0020]/u.test(text[index])) index += 1;
  }
  function stringToken() {
    const start = index;
    if (text[index] !== "\"") throw new Error(`expected string at ${index}`);
    index += 1;
    while (index < text.length) {
      const code = text.charCodeAt(index);
      if (code === 34) {
        index += 1;
        return JSON.parse(text.slice(start, index));
      }
      if (code < 32) throw new Error(`control character in string at ${index}`);
      if (code === 92) {
        index += 1;
        if (index >= text.length || !/["\\/bfnrtu]/u.test(text[index])) throw new Error(`invalid escape at ${index}`);
        if (text[index] === "u") {
          if (!/^[0-9a-fA-F]{4}$/u.test(text.slice(index + 1, index + 5))) throw new Error(`invalid unicode escape at ${index}`);
          index += 4;
        }
      }
      index += 1;
    }
    throw new Error("unterminated string");
  }
  function value() {
    whitespace();
    if (text[index] === "{") return object();
    if (text[index] === "[") return array();
    if (text[index] === "\"") return stringToken();
    const primitive = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/u.exec(text.slice(index));
    if (primitive === null) throw new Error(`invalid value at ${index}`);
    index += primitive[0].length;
    return JSON.parse(primitive[0]);
  }
  function object() {
    const output = {};
    const keys = new Set();
    index += 1;
    whitespace();
    if (text[index] === "}") {
      index += 1;
      return output;
    }
    while (index < text.length) {
      whitespace();
      const key = stringToken();
      if (keys.has(key)) throw new Error(`duplicate key ${JSON.stringify(key)}`);
      keys.add(key);
      whitespace();
      if (text[index] !== ":") throw new Error(`expected colon at ${index}`);
      index += 1;
      output[key] = value();
      whitespace();
      if (text[index] === "}") {
        index += 1;
        return output;
      }
      if (text[index] !== ",") throw new Error(`expected comma at ${index}`);
      index += 1;
    }
    throw new Error("unterminated object");
  }
  function array() {
    const output = [];
    index += 1;
    whitespace();
    if (text[index] === "]") {
      index += 1;
      return output;
    }
    while (index < text.length) {
      output.push(value());
      whitespace();
      if (text[index] === "]") {
        index += 1;
        return output;
      }
      if (text[index] !== ",") throw new Error(`expected comma at ${index}`);
      index += 1;
    }
    throw new Error("unterminated array");
  }
  const parsed = value();
  whitespace();
  if (index !== text.length) throw new Error(`trailing content at ${index}`);
  return parsed;
}

function pointerValue(document, reference) {
  if (reference === "#") return document;
  if (!reference.startsWith("#/")) return undefined;
  let current = document;
  for (const token of reference.slice(2).split("/")) {
    const key = token.replace(/~1/gu, "/").replace(/~0/gu, "~");
    if (typeof current !== "object" || current === null || !Object.hasOwn(current, key)) return undefined;
    current = current[key];
  }
  return current;
}

function inspectNode(node, location, document, seen) {
  if (typeof node !== "object" || node === null || seen.has(node)) return;
  seen.add(node);
  if (Array.isArray(node)) {
    for (let index = 0; index < node.length; index += 1) inspectNode(node[index], `${location}/${index}`, document, seen);
    return;
  }

  if (Object.hasOwn(node, "$ref")) {
    if (typeof node.$ref !== "string" || !node.$ref.startsWith("#")) fail(`${location}: remote or relative $ref is forbidden`);
    else if (pointerValue(document, node.$ref) === undefined) fail(`${location}: unresolved local $ref ${node.$ref}`);
  }
  const conditionalLocation = location.includes("/if") || location.includes("/then") || location.includes("/else");
  const declaresObjectShape = node.type === "object" || (!conditionalLocation && Object.hasOwn(node, "properties") && Object.hasOwn(node, "required"));
  if (declaresObjectShape) {
    if (node.additionalProperties !== false) fail(`${location}: object schemas must set additionalProperties to false`);
    if (Object.hasOwn(node, "properties") && (typeof node.properties !== "object" || node.properties === null || Array.isArray(node.properties))) fail(`${location}: properties must be an object`);
    if (Object.hasOwn(node, "required")) {
      if (!Array.isArray(node.required) || node.required.some((entry) => typeof entry !== "string") || new Set(node.required).size !== node.required.length) fail(`${location}: required must contain unique strings`);
      else if (typeof node.properties === "object" && node.properties !== null) for (const key of node.required) if (!Object.hasOwn(node.properties, key)) fail(`${location}: required property ${key} has no schema`);
    }
  }
  if (Object.hasOwn(node, "enum") && (!Array.isArray(node.enum) || node.enum.length === 0 || new Set(node.enum.map((entry) => JSON.stringify(entry))).size !== node.enum.length)) fail(`${location}: enum must be non-empty and unique`);
  if (Object.hasOwn(node, "type")) {
    const validTypes = new Set(["array", "boolean", "integer", "null", "number", "object", "string"]);
    const types = Array.isArray(node.type) ? node.type : [node.type];
    if (types.length === 0 || types.some((entry) => typeof entry !== "string" || !validTypes.has(entry)) || new Set(types).size !== types.length) fail(`${location}: invalid type declaration`);
  }
  for (const [key, value] of Object.entries(node)) inspectNode(value, `${location}/${key}`, document, seen);
}

const entries = (await readdir(schemaDirectory, { withFileTypes: true }))
  .filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
  .map((entry) => entry.name)
  .sort((left, right) => left.localeCompare(right, "en"));
const actual = new Set(entries);
for (const fileName of expectedFiles) if (!actual.has(fileName)) fail(`schemas: missing ${fileName}`);
for (const fileName of forbiddenFiles) if (actual.has(fileName)) fail(`schemas: forbidden legacy schema ${fileName}`);
for (const fileName of entries) if (!expectedFiles.includes(fileName)) fail(`schemas: unexpected schema ${fileName}`);

const identifiers = new Map();
for (const fileName of entries) {
  const location = `schemas/${fileName}`;
  let schema;
  try {
    schema = strictJson(await readFile(path.join(schemaDirectory, fileName), "utf8"));
  } catch (error) {
    fail(`${location}: strict JSON parse failed: ${error instanceof Error ? error.message : "unknown error"}`);
    continue;
  }
  if (typeof schema !== "object" || schema === null || Array.isArray(schema)) {
    fail(`${location}: root must be an object schema`);
    continue;
  }
  if (schema.$schema !== "https://json-schema.org/draft/2020-12/schema") fail(`${location}: $schema must pin JSON Schema draft 2020-12`);
  if (typeof schema.$id !== "string" || schema.$id.length === 0) fail(`${location}: non-empty $id is required`);
  else if (identifiers.has(schema.$id)) fail(`${location}: duplicate $id also used by ${identifiers.get(schema.$id)}`);
  else identifiers.set(schema.$id, location);
  if (schema.type !== "object") fail(`${location}: root type must be object`);
  if (schema.additionalProperties !== false) fail(`${location}: root additionalProperties must be false`);
  const parserName = authoritativeParsers.get(fileName);
  if (parserName === undefined || typeof schema.$comment !== "string" || !schema.$comment.includes(parserName) || !schema.$comment.includes("authoritative")) fail(`${location}: must identify ${parserName ?? "its runtime parser"} as authoritative`);
  if (!Array.isArray(schema.required) || !schema.required.includes("schemaVersion")) fail(`${location}: schemaVersion must be required`);
  if (schema.properties?.schemaVersion?.const !== "2.0.0") fail(`${location}: schemaVersion const must be 2.0.0`);
  inspectNode(schema, location, schema, new WeakSet());
  schemas.set(fileName, schema);
}

const manifestSchema = schemas.get("manifest.schema.json");
if (manifestSchema !== undefined) {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateManifestSchema = ajv.compile(manifestSchema);
  const baseManifest = {
    kind: "holdout-witness-manifest",
    schemaVersion: "2.0.0",
    artifacts: [
      { id: "exposure", role: "exposure", path: "exposure.jsonl", format: "jsonl" },
      { id: "protected", role: "protected", path: "protected.jsonl", format: "jsonl" },
    ],
    edges: [{ id: "edge", from: "exposure", to: "protected", checks: [{ id: "typed-id", kind: "typed-id-overlap", valueType: "string", exposurePointer: "/id", protectedPointer: "/id" }] }],
    limits: { maxFiles: 2, maxRecordsPerFile: 10, maxLineBytes: 1024, maxTotalBytes: 1048576, maxProjectedBytes: 1048576, maxProjectionWorkBytes: 1048576, maxComparisonWorkBytes: 1048576, maxCandidates: 100, maxFindings: 10, maxEvidenceBytes: 1048576 },
  };
  const clone = (value) => structuredClone(value);
  const runtimeAccepts = (value) => { try { parseManifest(value); return true; } catch { return false; } };
  const structuralCases = [
    { name: "valid manifest", value: clone(baseManifest), accepted: true },
    { name: "unknown root property", value: { ...clone(baseManifest), unknown: true }, accepted: false },
    { name: "backslash artifact path", value: (() => { const value = clone(baseManifest); value.artifacts[0].path = "data\\exposure.jsonl"; return value; })(), accepted: false },
    { name: "out-of-range threshold", value: (() => { const value = clone(baseManifest); value.edges[0].checks = [{ id: "near", kind: "near-match", version: "dice-bigram-v1", thresholdPermille: 1000, minimumNormalizedLength: 2, exposurePointer: "/id", protectedPointer: "/id" }]; return value; })(), accepted: false },
    { name: "duplicate pointer", value: (() => { const value = clone(baseManifest); value.edges[0].checks = [{ id: "exact", kind: "exact-projection", exposurePointers: ["/id", "/id"], protectedPointers: ["/id", "/other"] }]; return value; })(), accepted: false },
  ];
  for (const testCase of structuralCases) {
    const schemaAccepted = validateManifestSchema(testCase.value);
    const runtimeAccepted = runtimeAccepts(testCase.value);
    if (schemaAccepted !== testCase.accepted) fail(`schemas/manifest.schema.json: ${testCase.name} schema result was ${schemaAccepted}`);
    if (runtimeAccepted !== testCase.accepted) fail(`parseManifest: ${testCase.name} runtime result was ${runtimeAccepted}`);
  }
  const runtimeOnlyCases = [
    { name: "projection arity mismatch", value: (() => { const value = clone(baseManifest); value.edges[0].checks = [{ id: "exact", kind: "exact-projection", exposurePointers: ["/id"], protectedPointers: ["/id", "/other"] }]; return value; })() },
    { name: "duplicate artifact ID", value: (() => { const value = clone(baseManifest); value.artifacts[1].id = "exposure"; value.edges[0].to = "exposure"; return value; })() },
    { name: "unreferenced artifact", value: (() => { const value = clone(baseManifest); value.artifacts.push({ id: "unused", role: "protected", path: "unused.jsonl", format: "jsonl" }); value.limits.maxFiles = 3; return value; })() },
  ];
  for (const testCase of runtimeOnlyCases) {
    if (!validateManifestSchema(testCase.value)) fail(`schemas/manifest.schema.json: ${testCase.name} should remain a documented runtime-only invariant`);
    if (runtimeAccepts(testCase.value)) fail(`parseManifest: ${testCase.name} must be rejected by the authoritative runtime parser`);
  }
}

if (failures.length > 0) {
  process.stderr.write(`${failures.join("\n")}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write("schema contract valid\n");
}