import { readFile, readdir } from "node:fs/promises";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const failures = [];

function fail(message) {
  failures.push(message);
}

async function markdownFiles(directory) {
  const output = [];
  const entries = await readdir(directory, { withFileTypes: true });
  entries.sort((left, right) => left.name.localeCompare(right.name, "en"));
  for (const entry of entries) {
    const candidate = path.join(directory, entry.name);
    if (entry.isDirectory()) output.push(...await markdownFiles(candidate));
    else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) output.push(candidate);
  }
  return output;
}

function relative(filePath) {
  return path.relative(root, filePath).split(path.sep).join("/");
}

function requireMatch(label, text, expression, location) {
  if (!expression.test(text)) fail(`${location}: missing ${label}`);
}

const packageText = await readFile(path.join(root, "package.json"), "utf8");
let packageManifest;
try {
  packageManifest = JSON.parse(packageText);
} catch {
  throw new Error("package.json is not valid JSON");
}
if (packageManifest.version !== "2.0.0") fail(`package.json: package version must be 2.0.0, found ${String(packageManifest.version)}`);

const typesText = await readFile(path.join(root, "src", "types.ts"), "utf8");
for (const constant of ["SCHEMA_VERSION", "TOOL_VERSION"]) {
  const match = new RegExp(`export\\s+const\\s+${constant}\\s*=\\s*[\"']([^\"']+)[\"']`, "u").exec(typesText);
  if (match?.[1] !== "2.0.0") fail(`src/types.ts: ${constant} must be 2.0.0, found ${match?.[1] ?? "missing"}`);
}

const schemaDirectory = path.join(root, "schemas");
for (const entry of await readdir(schemaDirectory, { withFileTypes: true })) {
  if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
  const location = `schemas/${entry.name}`;
  try {
    const schema = JSON.parse(await readFile(path.join(schemaDirectory, entry.name), "utf8"));
    const version = schema?.properties?.schemaVersion?.const;
    if (version !== "2.0.0") fail(`${location}: schemaVersion const must be 2.0.0, found ${String(version ?? "missing")}`);
  } catch {
    fail(`${location}: invalid JSON`);
  }
}

const readmePath = path.join(root, "README.md");
const chineseOverviewPath = path.join(root, "docs", "OVERVIEW.zh-CN.md");
const files = [readmePath, ...await markdownFiles(path.join(root, "docs"))];
const documents = new Map();
for (const filePath of files) documents.set(filePath, await readFile(filePath, "utf8"));

const receiptWord = new RegExp(`\\b${"rece" + "ipt"}s?\\b`, "iu");
const historicalReceipt = /\b(?:v1|legacy|historical|deprecated|obsolete|removed|no longer|does not|do not|not (?:a|the|an)|without)\b|旧版|旧合同|历史|弃用|废弃|已移除|不再|不是|不会|不输出/iu;
for (const [filePath, text] of documents) {
  const location = relative(filePath);
  if (/(?:holdout-witness|dist\/cli\.js)\s+--manifest\b/iu.test(text)) fail(`${location}: legacy top-level --manifest invocation is forbidden`);
  if (/--report\b/iu.test(text)) fail(`${location}: legacy --report option is forbidden`);
  if (/schemaVersion[\s"'`:]*1\.0(?:\.0)?\b/iu.test(text)) fail(`${location}: legacy schemaVersion 1.0 is forbidden`);
  const paragraphs = text.split(/\r?\n\s*\r?\n/u);
  for (const paragraph of paragraphs) {
    if (receiptWord.test(paragraph) && !historicalReceipt.test(paragraph)) {
      fail(`${location}: receipt is described as a current contract`);
      break;
    }
  }
}

const readme = documents.get(readmePath) ?? "";
const chineseOverview = documents.get(chineseOverviewPath) ?? "";
for (const [label, expression] of [
  ["npm quickstart", /npm install --save-dev holdout-witness@2\.0\.0/u],
  ["clean passing example", /examples\/clean|holdout-witness-demo\/holdout-witness\.json/u],
  ["GitHub Actions example", /## GitHub Actions[\s\S]*dist\/cli\.js scan/iu],
  ["schema authority statement", /parseManifest.{0,80}authoritative/isu],
]) requireMatch(label, readme, expression, "README.md");
const commands = ["keygen", "freeze", "scope", "approve", "state", "scan", "baseline", "attest", "verify", "recover"];
for (const [location, text] of [["README.md", readme], ["docs/OVERVIEW.zh-CN.md", chineseOverview]]) {
  for (const command of commands) requireMatch(`v2 command ${command}`, text, new RegExp(`(?:^|[^a-z0-9-])${command}(?:$|[^a-z0-9-])`, "imu"), location);
}

const overviewContracts = [
  ["private forensic report", /private[\s-]+forensic[\s-]+report|--private-report/iu, /私有.{0,8}(?:取证|法证).{0,8}报告|--private-report/iu],
  ["controlled attestation", /controlled[\s-]+attestation/iu, /受控.{0,4}(?:证明|证明书|认证)|controlled[\s-]+attestation/iu],
  ["Ed25519", /\bEd25519\b/u, /\bEd25519\b/u],
  ["trust root", /trust[\s-]+root/iu, /信任根|trust[\s-]+root/iu],
  ["exit codes", /exit[\s-]+codes?|exit[\s-]+status/iu, /退出码|退出状态/iu],
  ["Windows ACL", /Windows.{0,24}\bACLs?\b|\bACLs?\b.{0,24}Windows/isu, /Windows.{0,24}ACL|ACL.{0,24}Windows/isu],
  ["POSIX permissions", /POSIX.{0,32}(?:permission|mode)|(?:permission|mode).{0,32}POSIX/isu, /POSIX.{0,24}(?:权限|模式)|(?:权限|模式).{0,24}POSIX/isu],
  ["administrator threat boundary", /(?:administrator|admin).{0,80}(?:threat|boundary|cannot|not protect)|(?:threat|boundary).{0,80}(?:administrator|admin)/isu, /管理员.{0,80}(?:威胁|边界|无法|不能|不防御)|(?:威胁|边界).{0,80}管理员/isu],
];
for (const [label, englishExpression, chineseExpression] of overviewContracts) {
  requireMatch(label, readme, englishExpression, "README.md");
  requireMatch(label, chineseOverview, chineseExpression, "docs/OVERVIEW.zh-CN.md");
}

if (failures.length > 0) {
  process.stderr.write(`${failures.join("\n")}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write("documentation contract valid\n");
}