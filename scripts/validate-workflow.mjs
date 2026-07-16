import { readFile } from "node:fs/promises";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const workflowPath = path.join(root, ".github", "workflows", "ci.yml");
const text = await readFile(workflowPath, "utf8");
const failures = [];
const reviewedActionShas = new Map([
  ["checkout", "9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0"],
  ["setup-node", "820762786026740c76f36085b0efc47a31fe5020"],
]);

function fail(message) {
  failures.push(`.github/workflows/ci.yml: ${message}`);
}

const activeLines = text
  .split(/\r?\n/u)
  .map((line) => line.replace(/\s+#.*$/u, ""))
  .filter((line) => line.trim().length > 0);
const active = activeLines.join("\n");

if (/^\s*pull_request_target\s*:/mu.test(active)) fail("pull_request_target is forbidden");
if (/\bwrite-all\b|:\s*write\b/iu.test(active)) fail("write permissions are forbidden");
if (!/^permissions:\s*\n\s+contents:\s*read\s*$/mu.test(active)) fail("top-level permissions must contain contents: read");

for (const runner of ["ubuntu-latest", "windows-latest"]) {
  if (!new RegExp(`(?:^|[\\s,[\"'])${runner}(?:$|[\\s,\\]\"'])`, "mu").test(active)) fail(`runner ${runner} is required`);
}

const nodeVersions = new Set();
for (const match of active.matchAll(/\bnode(?:-version)?\s*:\s*\[([^\]]+)\]/giu)) {
  for (const version of match[1].match(/\b\d+\b/gu) ?? []) nodeVersions.add(Number(version));
}
const nodeBlock = /\bnode\s*:\s*\n((?:\s+-\s*["']?\d+["']?\s*\n?)+)/iu.exec(active);
if (nodeBlock !== null) for (const version of nodeBlock[1].match(/\b\d+\b/gu) ?? []) nodeVersions.add(Number(version));
if (nodeVersions.size !== 1 || !nodeVersions.has(24)) fail("the matrix must contain only Node 24");

for (const command of ["npm ci --ignore-scripts", "npm run validate", "npm audit"]) {
  if (!activeLines.some((line) => new RegExp(`^\\s*-\\s+run:\\s*${command.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")}\\s*$`, "u").test(line))) fail(`missing exact step: ${command}`);
}

const requiredActions = new Map([["checkout", 0], ["setup-node", 0]]);
for (const match of active.matchAll(/\buses:\s*actions\/(checkout|setup-node)@([^\s]+)/giu)) {
  const action = match[1].toLowerCase();
  const reference = match[2];
  requiredActions.set(action, (requiredActions.get(action) ?? 0) + 1);
  if (/^v\d+$/iu.test(reference)) fail(`actions/${action} must not use floating tag @${reference}`);
  if (!/^[a-f0-9]{40}$/iu.test(reference)) fail(`actions/${action} must be pinned to a 40-character commit SHA`);
  if (reference.toLowerCase() !== reviewedActionShas.get(action)) fail(`actions/${action} must use the reviewed Node 24 runtime commit`);
}
for (const [action, count] of requiredActions) if (count === 0) fail(`actions/${action} is required`);

if (failures.length > 0) {
  process.stderr.write(`${failures.join("\n")}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write("workflow contract valid\n");
}