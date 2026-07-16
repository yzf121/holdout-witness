import { readFile, readdir } from "node:fs/promises";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const sourceRoots = ["src", "tests", "scripts"];
const textExtensions = new Set([".cjs", ".cts", ".js", ".json", ".md", ".mjs", ".mts", ".ps1", ".sh", ".ts", ".tsx", ".yaml", ".yml"]);
const failures = [];

function relative(filePath) {
  return path.relative(root, filePath).split(path.sep).join("/");
}

function fail(filePath, line, message) {
  failures.push(`${relative(filePath)}:${line}: ${message}`);
}

async function collect(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  entries.sort((left, right) => left.name.localeCompare(right.name, "en"));
  const files = [];
  for (const entry of entries) {
    const candidate = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await collect(candidate));
    else if (entry.isFile() && textExtensions.has(path.extname(entry.name).toLowerCase())) files.push(candidate);
  }
  return files;
}

function lineNumber(text, offset) {
  let line = 1;
  for (let index = 0; index < offset; index += 1) if (text.charCodeAt(index) === 10) line += 1;
  return line;
}

function firstMatch(text, expression) {
  expression.lastIndex = 0;
  return expression.exec(text);
}

function inspectCommon(filePath, text) {
  const lines = text.split(/\r?\n/u);
  const taskMarkers = new RegExp(`\\b(?:${"TO" + "DO"}|${"FIX" + "ME"})\\b`, "iu");
  const conflictMarkers = new RegExp(`^(?:${"<".repeat(7)}|${"=".repeat(7)}|${">".repeat(7)})(?:\\s|$)`, "u");
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (/[ \t]+$/u.test(line)) fail(filePath, index + 1, "trailing whitespace is forbidden");
    if (line.includes("\t")) fail(filePath, index + 1, "tab characters are forbidden");
    if (conflictMarkers.test(line)) fail(filePath, index + 1, "merge-conflict marker is forbidden");
    if (taskMarkers.test(line)) fail(filePath, index + 1, "unfinished-work marker is forbidden");
  }

  const dynamicNames = ["ev" + "al", "Fun" + "ction"];
  const dynamicPatterns = [
    new RegExp(`\\b${dynamicNames[0]}\\s*\\(`, "u"),
    new RegExp(`\\bnew\\s+${dynamicNames[1]}\\s*\\(`, "u"),
    new RegExp(`\\b${dynamicNames[1]}\\s*\\(\\s*[\"'${String.fromCharCode(96)}]`, "u"),
    /from\s+["']node:vm["']|import\s*\(\s*["']node:vm["']\s*\)/u,
    /\b(?:runInContext|runInNewContext|runInThisContext|compileFunction)\s*\(/u,
    /\bWebAssembly\s*\.\s*(?:compile|instantiate)\s*\(/u,
    /\bimport\s*\(\s*(?!["'])/u,
  ];
  for (const expression of dynamicPatterns) {
    const match = firstMatch(text, expression);
    if (match !== null) fail(filePath, lineNumber(text, match.index), "dynamic code execution is forbidden");
  }
}

function inspectSource(filePath, text) {
  const networkModules = ["http", "https", "net", "tls", "dgram", "dns"].map((name) => `node:${name}`);
  for (const moduleName of networkModules) {
    const expression = new RegExp(`[\"']${moduleName}(?:/[^\"']*)?[\"']`, "u");
    const match = firstMatch(text, expression);
    if (match !== null) fail(filePath, lineNumber(text, match.index), `network module ${moduleName} is forbidden in src`);
  }
  for (const apiName of ["fet" + "ch", "Web" + "Socket"]) {
    const expression = new RegExp(`\\b${apiName}\\s*(?:\\(|\\.)`, "u");
    const match = firstMatch(text, expression);
    if (match !== null) fail(filePath, lineNumber(text, match.index), `network API ${apiName} is forbidden in src`);
  }

  const shellMatch = firstMatch(text, /\bshell\s*:\s*true\b/u);
  if (shellMatch !== null) fail(filePath, lineNumber(text, shellMatch.index), "shell:true is forbidden");

  const childProcessModule = `node:${"child" + "_process"}`;
  const childProcessExpression = new RegExp(`[\"']${childProcessModule}[\"']`, "u");
  const childProcessMatch = firstMatch(text, childProcessExpression);
  if (childProcessMatch !== null) {
    if (relative(filePath) !== "src/secure-io.ts") {
      fail(filePath, lineNumber(text, childProcessMatch.index), "child_process is only allowed in src/secure-io.ts");
    } else {
      const forbiddenPrimitive = firstMatch(text, /\b(?:exec|execSync|execFileSync|spawn|spawnSync|fork)\s*\(/u);
      if (forbiddenPrimitive !== null) fail(filePath, lineNumber(text, forbiddenPrimitive.index), "secure-io may only use promisified execFile");
      const calls = [...text.matchAll(/\bexecFileAsync\s*\(\s*([^,\r\n]+)/gu)];
      if (calls.length === 0) fail(filePath, 1, "secure-io child_process import has no auditable execFileAsync calls");
      for (const call of calls) {
        const commandExpression = call[1]?.trim() ?? "";
        const commandMatch = /^(?:"([^"]+)"|'([^']+)')$/u.exec(commandExpression);
        const command = commandMatch?.[1] ?? commandMatch?.[2];
        if (command !== "powershell.exe" && command !== "whoami.exe") {
          fail(filePath, lineNumber(text, call.index), "secure-io subprocess executable must be the fixed powershell.exe or whoami.exe literal");
        }
      }
    }
  }

  if (/\.(?:ts|tsx|mts|cts)$/iu.test(filePath)) {
    const absoluteFactoryPath = /(?:[A-Za-z]:[\\/]|\\\\|\/(?![*/]))[^\r\n"'\x60]*(?:[\\/](?:factory|research)(?:[\\/]|\b))/iu;
    const pathMatch = firstMatch(text, absoluteFactoryPath);
    if (pathMatch !== null) fail(filePath, lineNumber(text, pathMatch.index), "TypeScript must not reference absolute factory/research paths");
  }
}

function inspectPackage() {
  return readFile(path.join(root, "package.json"), "utf8").then((text) => {
    let manifest;
    try {
      manifest = JSON.parse(text);
    } catch {
      failures.push("package.json: invalid JSON");
      return;
    }
    for (const field of ["dependencies", "optionalDependencies", "peerDependencies", "bundledDependencies", "bundleDependencies"]) {
      if (Object.hasOwn(manifest, field)) failures.push(`package.json: runtime dependency field ${field} is forbidden`);
    }
  });
}

for (const sourceRoot of sourceRoots) {
  const files = await collect(path.join(root, sourceRoot));
  for (const filePath of files) {
    const text = await readFile(filePath, "utf8");
    inspectCommon(filePath, text);
    if (relative(filePath).startsWith("src/")) inspectSource(filePath, text);
  }
}
await inspectPackage();

if (failures.length > 0) {
  process.stderr.write(`${failures.join("\n")}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write("source lint valid\n");
}