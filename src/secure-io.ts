import { createHash, randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { constants } from "node:fs";
import { chmod, link, lstat, mkdir, open, opendir, realpath, rm, stat } from "node:fs/promises";
import path from "node:path";
import { TextDecoder } from "node:util";
import { promisify } from "node:util";
import type { Digest, JsonRecord } from "./types.js";
import { isJsonObject, compareCodeUnits, parseStrictJson } from "./json.js";

export class SecureIoError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "SecureIoError";
  }
}

const execFileAsync = promisify(execFile);
const MAX_CLAIM_DIRECTORY_ENTRIES = process.platform === "win32" ? 1024 : 10_000;
let currentWindowsSid: Promise<string> | undefined;

function windowsSystemExecutable(name: "icacls.exe" | "powershell.exe" | "whoami.exe"): string {
  const systemRoot = process.env.SystemRoot;
  if (process.platform !== "win32" || systemRoot === undefined || !path.win32.isAbsolute(systemRoot)) throw new SecureIoError("windows-system-path-unavailable");
  return name === "powershell.exe" ? path.win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", name) : path.win32.join(systemRoot, "System32", name);
}

interface WindowsAclRule { Sid: string; Type: string; FullControl: boolean; Inherited: boolean; InheritanceFlags: number; PropagationFlags: number }
interface WindowsAcl { Owner: string; Protected: boolean; Rules: WindowsAclRule[] }

async function windowsSid(): Promise<string> {
  currentWindowsSid ??= execFileAsync(windowsSystemExecutable("whoami.exe"), ["/user", "/fo", "csv", "/nh"], { windowsHide: true, shell: false })
    .then(({ stdout }) => {
      const match = stdout.trim().match(/"(S-\d(?:-\d+)+)"\s*$/);
      if (match?.[1] === undefined) throw new SecureIoError("windows-acl-unavailable");
      return match[1];
    })
    .catch((error: unknown) => {
      if (error instanceof SecureIoError) throw error;
      throw new SecureIoError("windows-acl-unavailable");
    });
  return currentWindowsSid;
}

function parseWindowsAcl(value: string): WindowsAcl {
  let parsed: unknown;
  try { parsed = JSON.parse(value); } catch { throw new SecureIoError("windows-acl-verification-failed"); }
  if (typeof parsed !== "object" || parsed === null) throw new SecureIoError("windows-acl-verification-failed");
  const candidate = parsed as { Owner?: unknown; Protected?: unknown; Rules?: unknown };
  if (typeof candidate.Owner !== "string" || candidate.Protected !== true || !Array.isArray(candidate.Rules)) throw new SecureIoError("windows-acl-verification-failed");
  const rules = candidate.Rules.map((rule): WindowsAclRule => {
    if (typeof rule !== "object" || rule === null) throw new SecureIoError("windows-acl-verification-failed");
    const entry = rule as Record<string, unknown>;
    if (typeof entry.Sid !== "string" || typeof entry.Type !== "string" || typeof entry.FullControl !== "boolean" || typeof entry.Inherited !== "boolean" || typeof entry.InheritanceFlags !== "number" || typeof entry.PropagationFlags !== "number") throw new SecureIoError("windows-acl-verification-failed");
    return { Sid: entry.Sid, Type: entry.Type, FullControl: entry.FullControl, Inherited: entry.Inherited, InheritanceFlags: entry.InheritanceFlags, PropagationFlags: entry.PropagationFlags };
  });
  return { Owner: candidate.Owner, Protected: true, Rules: rules };
}

async function verifyPrivateWindowsAcl(targetPath: string, sid: string, directory: boolean): Promise<void> {
  const script = [
    "& {",
    "$ErrorActionPreference='Stop'",
    "Import-Module Microsoft.PowerShell.Security -ErrorAction Stop",
    "$targetPath=[Environment]::GetEnvironmentVariable('HOLDOUT_WITNESS_TARGET_PATH','Process')",
    "$acl=Get-Acl -LiteralPath $targetPath",
    "$rules=@($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [pscustomobject]@{ Sid=$_.IdentityReference.Value; Type=$_.AccessControlType.ToString(); FullControl=($_.FileSystemRights -eq [System.Security.AccessControl.FileSystemRights]::FullControl); Inherited=$_.IsInherited; InheritanceFlags=[int]$_.InheritanceFlags; PropagationFlags=[int]$_.PropagationFlags } })",
    "[pscustomobject]@{ Owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; Protected=$acl.AreAccessRulesProtected; Rules=$rules } | ConvertTo-Json -Depth 5 -Compress",
    "}",
  ].join(";");
  let acl: WindowsAcl;
  try {
    const { stdout } = await execFileAsync(windowsSystemExecutable("powershell.exe"), ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, shell: false, env: { ...process.env, HOLDOUT_WITNESS_TARGET_PATH: targetPath } });
    acl = parseWindowsAcl(stdout.trim());
  } catch (error) {
    if (error instanceof SecureIoError) throw error;
    throw new SecureIoError("windows-acl-verification-failed");
  }
  if (acl.Owner !== sid) throw new SecureIoError("windows-acl-verification-failed");
  const expected = new Set([sid, "S-1-5-18", "S-1-5-32-544"]);
  const expectedInheritanceFlags = directory ? 3 : 0;
  if (acl.Rules.length !== expected.size) throw new SecureIoError("windows-acl-verification-failed");
  for (const rule of acl.Rules) {
    if (!expected.delete(rule.Sid) || rule.Type !== "Allow" || !rule.FullControl || rule.Inherited || rule.InheritanceFlags !== expectedInheritanceFlags || rule.PropagationFlags !== 0) throw new SecureIoError("windows-acl-verification-failed");
  }
  if (expected.size !== 0) throw new SecureIoError("windows-acl-verification-failed");
}

async function hardenPrivatePath(targetPath: string, directory: boolean): Promise<void> {
  if (process.platform !== "win32") return;
  const sid = await windowsSid();
  const inheritance = directory ? "[System.Security.AccessControl.InheritanceFlags]'ObjectInherit,ContainerInherit'" : "[System.Security.AccessControl.InheritanceFlags]::None";
  try {
    await execFileAsync(windowsSystemExecutable("icacls.exe"), [targetPath, "/setowner", `*${sid}`, "/C", "/Q"], { windowsHide: true, shell: false });
    const script = [
      "& {",
      "$ErrorActionPreference='Stop'",
      "Import-Module Microsoft.PowerShell.Security -ErrorAction Stop",
      "$targetPath=[Environment]::GetEnvironmentVariable('HOLDOUT_WITNESS_TARGET_PATH','Process')",
      "$ownerSid=[Environment]::GetEnvironmentVariable('HOLDOUT_WITNESS_OWNER_SID','Process')",
      "$acl=Get-Acl -LiteralPath $targetPath",
      "$acl.SetAccessRuleProtection($true,$false)",
      "$existing=@($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))",
      "foreach($rule in $existing) { $acl.RemoveAccessRuleSpecific($rule) }",
      `$inheritance=${inheritance}`,
      "$propagation=[System.Security.AccessControl.PropagationFlags]::None",
      "foreach($ruleSid in @($ownerSid,'S-1-5-18','S-1-5-32-544')) {",
      "$identity=New-Object System.Security.Principal.SecurityIdentifier($ruleSid)",
      "$rule=New-Object System.Security.AccessControl.FileSystemAccessRule($identity,[System.Security.AccessControl.FileSystemRights]::FullControl,$inheritance,$propagation,[System.Security.AccessControl.AccessControlType]::Allow)",
      "$acl.AddAccessRule($rule)",
      "}",
      "Set-Acl -LiteralPath $targetPath -AclObject $acl",
      "}",
    ].join(";");
    await execFileAsync(windowsSystemExecutable("powershell.exe"), ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, shell: false, env: { ...process.env, HOLDOUT_WITNESS_TARGET_PATH: targetPath, HOLDOUT_WITNESS_OWNER_SID: sid } });
  } catch (error) {
    if (process.env.HOLDOUT_WITNESS_DEBUG_ACL === "1") {
      const candidate = error as { code?: unknown; message?: unknown; stderr?: unknown; stdout?: unknown };
      console.error(JSON.stringify({ stage: "windows-acl-hardening", code: candidate.code, message: candidate.message, stderr: candidate.stderr, stdout: candidate.stdout }));
    }
    throw new SecureIoError("windows-acl-hardening-failed");
  }
  await verifyPrivateWindowsPath(targetPath, directory, sid);
}

async function verifyPrivatePosixPath(targetPath: string, directory: boolean): Promise<void> {
  const value = await lstat(targetPath, { bigint: true }).catch(() => undefined);
  if (value === undefined) throw new SecureIoError("input-unavailable");
  if (value.isSymbolicLink() || (directory ? !value.isDirectory() : !value.isFile())) throw new SecureIoError(directory ? "not-directory" : "not-regular-file");
  if (!directory && value.nlink !== 1n) throw new SecureIoError("multiple-hardlinks-rejected");
  const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (currentUid === undefined || value.uid !== BigInt(currentUid)) throw new SecureIoError("private-path-owner-mismatch");
  if ((Number(value.mode) & 0o7777) !== (directory ? 0o700 : 0o600)) throw new SecureIoError("private-path-permission-mismatch");
}

async function verifyPrivateWindowsPath(targetPath: string, directory: boolean, sid?: string): Promise<void> {
  const value = await lstat(targetPath, { bigint: true }).catch(() => undefined);
  if (value === undefined) throw new SecureIoError("input-unavailable");
  if (value.isSymbolicLink() || (directory ? !value.isDirectory() : !value.isFile())) throw new SecureIoError(directory ? "not-directory" : "not-regular-file");
  if (!directory && value.nlink !== 1n) throw new SecureIoError("multiple-hardlinks-rejected");
  await verifyPrivateWindowsAcl(targetPath, sid ?? await windowsSid(), directory);
}

interface Identity { dev: string; ino: string; size: number; mtimeMs: string; ctimeMs: string; mtimeNs: string; ctimeNs: string; nlink: string | null }
export interface JsonlProjectionResult<T> {
  projected: T[];
  bytes: number;
  records: number;
  digest: Digest;
  projectedBytes: number;
  projectionWorkBytes: number;
  issue?: { code: string; recordOrdinal: number | null; pointer: string | null };
  identity?: Identity;
  realPath?: string;
}

export interface ProjectionBudget {
  readonly remainingProjectedBytes: number;
  readonly remainingProjectionWorkBytes: number;
  consumeProjectedBytes(bytes: number): boolean;
  consumeProjectionWorkBytes(bytes: number): boolean;
}

function identityOf(value: { dev: bigint; ino: bigint; size: bigint; mtimeMs: bigint; ctimeMs: bigint; mtimeNs: bigint; ctimeNs: bigint; nlink?: bigint }): Identity {
  const size = Number(value.size);
  if (!Number.isSafeInteger(size)) throw new SecureIoError("input-byte-budget-exceeded");
  return { dev: value.dev.toString(), ino: value.ino.toString(), size, mtimeMs: value.mtimeMs.toString(), ctimeMs: value.ctimeMs.toString(), mtimeNs: value.mtimeNs.toString(), ctimeNs: value.ctimeNs.toString(), nlink: typeof value.nlink === "bigint" ? value.nlink.toString() : null };
}

function sameIdentity(left: Identity, right: Identity): boolean {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size && left.mtimeMs === right.mtimeMs && left.ctimeMs === right.ctimeMs && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs && (left.nlink === null || right.nlink === null || left.nlink === right.nlink);
}

async function rejectSymlinkComponents(absolutePath: string, finalKind: "file" | "directory", allowMissingFinal = false): Promise<void> {
  const resolved = path.resolve(absolutePath);
  const parsed = path.parse(resolved);
  let current = parsed.root;
  const components = resolved.slice(parsed.root.length).split(path.sep).filter(Boolean);
  for (let index = 0; index < components.length; index += 1) {
    current = path.join(current, components[index] as string);
    const final = index === components.length - 1;
    try {
      const value = await lstat(current);
      if (value.isSymbolicLink()) throw new SecureIoError("symlink-rejected");
      if (!final && !value.isDirectory()) throw new SecureIoError("non-directory-component");
      if (final && finalKind === "file" && !value.isFile()) throw new SecureIoError("not-regular-file");
      if (final && finalKind === "directory" && !value.isDirectory()) throw new SecureIoError("not-directory");
    } catch (error) {
      if (allowMissingFinal && final && (error as NodeJS.ErrnoException).code === "ENOENT") return;
      if (error instanceof SecureIoError) throw error;
      throw new SecureIoError("input-unavailable");
    }
  }
}

function assertContained(root: string, candidate: string): void {
  const relative = path.relative(root, candidate);
  if (relative === "" || (!relative.startsWith(`..${path.sep}`) && relative !== ".." && !path.isAbsolute(relative))) return;
  throw new SecureIoError("containment-rejected");
}

async function verifiedOpen(filePath: string): Promise<{ handle: Awaited<ReturnType<typeof open>>; before: Identity; absolutePath: string }> {
  const absolutePath = path.resolve(filePath);
  await rejectSymlinkComponents(absolutePath, "file");
  const before = identityOf(await lstat(absolutePath, { bigint: true }));
  const noFollow = typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;
  let handle;
  try {
    handle = await open(absolutePath, constants.O_RDONLY | noFollow);
  } catch {
    throw new SecureIoError("input-open-failed");
  }
  const opened = await handle.stat({ bigint: true });
  if (!opened.isFile() || !sameIdentity(before, identityOf(opened))) {
    await handle.close();
    throw new SecureIoError("toctou-detected");
  }
  return { handle, before, absolutePath };
}

async function verifyPrivateOpened(opened: { handle: Awaited<ReturnType<typeof open>>; before: Identity; absolutePath: string }, expectedLinks = 1n): Promise<void> {
  const handleStat = await opened.handle.stat({ bigint: true });
  if (!handleStat.isFile() || !sameIdentity(opened.before, identityOf(handleStat))) throw new SecureIoError("toctou-detected");
  if (handleStat.nlink !== expectedLinks) throw new SecureIoError("multiple-hardlinks-rejected");
  if (process.platform === "win32") {
    await verifyPrivateWindowsAcl(opened.absolutePath, await windowsSid(), false);
    const pathStat = await lstat(opened.absolutePath, { bigint: true }).catch(() => undefined);
    const handleAfterAcl = await opened.handle.stat({ bigint: true });
    if (pathStat === undefined || pathStat.isSymbolicLink() || !pathStat.isFile() || !sameIdentity(identityOf(handleAfterAcl), identityOf(pathStat)) || !sameIdentity(opened.before, identityOf(handleAfterAcl))) throw new SecureIoError("toctou-detected");
    return;
  }
  const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (currentUid === undefined || handleStat.uid !== BigInt(currentUid)) throw new SecureIoError("private-path-owner-mismatch");
  if ((Number(handleStat.mode) & 0o7777) !== 0o600) throw new SecureIoError("private-path-permission-mismatch");
}

async function verifyAfter(absolutePath: string, before: Identity, handle: Awaited<ReturnType<typeof open>>): Promise<void> {
  const openedAfter = identityOf(await handle.stat({ bigint: true }));
  if (!sameIdentity(before, openedAfter)) throw new SecureIoError("toctou-detected");
  const after = await lstat(absolutePath, { bigint: true }).catch(() => undefined);
  if (after === undefined || after.isSymbolicLink() || !after.isFile() || !sameIdentity(openedAfter, identityOf(after))) throw new SecureIoError("toctou-detected");
}

async function fsyncDirectory(directory: string): Promise<void> {
  let handle;
  try {
    handle = await open(directory, constants.O_RDONLY);
    await handle.sync();
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (process.platform !== "win32" || (code !== "EPERM" && code !== "EISDIR" && code !== "EINVAL" && code !== "EBADF")) throw error;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function secureReadBuffer(filePath: string, maxBytes: number): Promise<Buffer> {
  const opened = await verifiedOpen(filePath);
  try {
    if (opened.before.size > maxBytes) throw new SecureIoError("input-byte-budget-exceeded");
    const output = Buffer.allocUnsafe(opened.before.size);
    let offset = 0;
    while (offset < output.length) {
      const result = await opened.handle.read(output, offset, output.length - offset, offset);
      if (result.bytesRead === 0) throw new SecureIoError("input-truncated");
      offset += result.bytesRead;
    }
    await verifyAfter(opened.absolutePath, opened.before, opened.handle);
    return output;
  } finally {
    await opened.handle.close();
  }
}

export async function secureReadText(filePath: string, maxBytes: number): Promise<string> {
  const data = await secureReadBuffer(filePath, maxBytes);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    throw new SecureIoError("invalid-utf8");
  }
}

export async function secureReadPrivateBuffer(filePath: string, maxBytes: number, expectedLinks = 1n): Promise<Buffer> {
  const opened = await verifiedOpen(filePath);
  try {
    await verifyPrivateOpened(opened, expectedLinks);
    if (opened.before.size > maxBytes) throw new SecureIoError("input-byte-budget-exceeded");
    const output = Buffer.allocUnsafe(opened.before.size);
    let offset = 0;
    while (offset < output.length) {
      const result = await opened.handle.read(output, offset, output.length - offset, offset);
      if (result.bytesRead === 0) throw new SecureIoError("input-truncated");
      offset += result.bytesRead;
    }
    await verifyAfter(opened.absolutePath, opened.before, opened.handle);
    return output;
  } finally {
    await opened.handle.close();
  }
}

export async function secureReadPrivateText(filePath: string, maxBytes: number, expectedLinks = 1n): Promise<string> {
  const data = await secureReadPrivateBuffer(filePath, maxBytes, expectedLinks);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch {
    throw new SecureIoError("invalid-utf8");
  }
}

export async function manifestRoot(manifestPath: string): Promise<string> {
  const parent = path.dirname(path.resolve(manifestPath));
  await rejectSymlinkComponents(parent, "directory");
  return realpath(parent);
}

export async function secureReadJsonlProjected<T>(
  root: string,
  relativePath: string,
  limits: { maxRecords: number; maxLineBytes: number; maxFileBytes: number; maxProjectedBytes: number; maxProjectionWorkBytes: number },
  projector: (record: JsonRecord, ordinal: number, budget: ProjectionBudget) => { value?: T; issue?: { code: string; pointer: string | null } },
): Promise<JsonlProjectionResult<T>> {
  const candidate = path.resolve(root, ...relativePath.split("/"));
  let resolved: string;
  try {
    await rejectSymlinkComponents(candidate, "file");
    resolved = await realpath(candidate);
    assertContained(root, resolved);
  } catch (error) {
    return { projected: [], bytes: 0, records: 0, digest: `sha256:${createHash("sha256").digest("hex")}`, projectedBytes: 0, projectionWorkBytes: 0, issue: { code: error instanceof SecureIoError ? error.code : "input-unavailable", recordOrdinal: null, pointer: null } };
  }
  let opened;
  try {
    opened = await verifiedOpen(resolved);
  } catch (error) {
    return { projected: [], bytes: 0, records: 0, digest: `sha256:${createHash("sha256").digest("hex")}`, projectedBytes: 0, projectionWorkBytes: 0, issue: { code: error instanceof SecureIoError ? error.code : "input-open-failed", recordOrdinal: null, pointer: null } };
  }
  if (opened.before.size > limits.maxFileBytes) {
    await opened.handle.close();
    return { projected: [], bytes: 0, records: 0, digest: `sha256:${createHash("sha256").digest("hex")}`, projectedBytes: 0, projectionWorkBytes: 0, issue: { code: "total-byte-budget-exceeded", recordOrdinal: null, pointer: null }, identity: opened.before, realPath: resolved };
  }
  if (opened.before.nlink !== null && opened.before.nlink !== "1") {
    await opened.handle.close();
    return { projected: [], bytes: 0, records: 0, digest: `sha256:${createHash("sha256").digest("hex")}`, projectedBytes: 0, projectionWorkBytes: 0, issue: { code: "multiple-hardlinks-rejected", recordOrdinal: null, pointer: null }, identity: opened.before, realPath: resolved };
  }
  const projected: T[] = [];
  const chunks: Buffer[] = [];
  const hash = createHash("sha256");
  const buffer = Buffer.allocUnsafe(65_536);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let position = 0;
  let pendingBytes = 0;
  let records = 0;
  let projectedBytes = 0;
  let projectionWorkBytes = 0;
  let issue: JsonlProjectionResult<T>["issue"];
  const consume = (input: Buffer): boolean => {
    let line = input;
    if (line.length > 0 && line[line.length - 1] === 13) line = line.subarray(0, -1);
    const ordinal = records + 1;
    if (line.length === 0) { issue = { code: "empty-jsonl-line", recordOrdinal: ordinal, pointer: null }; return false; }
    if (records >= limits.maxRecords) { issue = { code: "record-budget-exceeded", recordOrdinal: ordinal, pointer: null }; return false; }
    let value: unknown;
    try { value = parseStrictJson(decoder.decode(line), { maxDepth: 64, maxNodes: Math.max(16, Math.min(250_000, line.length + 1)) }); } catch { issue = { code: "invalid-jsonl-record", recordOrdinal: ordinal, pointer: null }; return false; }
    if (!isJsonObject(value)) { issue = { code: "jsonl-record-not-object", recordOrdinal: ordinal, pointer: null }; return false; }
    records += 1;
    let budgetIssue: { code: string; pointer: null } | undefined;
    const budget: ProjectionBudget = {
      get remainingProjectedBytes() { return limits.maxProjectedBytes - projectedBytes; },
      get remainingProjectionWorkBytes() { return limits.maxProjectionWorkBytes - projectionWorkBytes; },
      consumeProjectedBytes(bytes: number): boolean {
        if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > limits.maxProjectedBytes - projectedBytes) { budgetIssue = { code: "projected-byte-budget-exceeded", pointer: null }; return false; }
        projectedBytes += bytes;
        return true;
      },
      consumeProjectionWorkBytes(bytes: number): boolean {
        if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > limits.maxProjectionWorkBytes - projectionWorkBytes) { budgetIssue = { code: "projection-work-budget-exceeded", pointer: null }; return false; }
        projectionWorkBytes += bytes;
        return true;
      },
    };
    const result = projector(value as JsonRecord, records, budget);
    if (budgetIssue !== undefined) { issue = { ...budgetIssue, recordOrdinal: records }; return false; }
    if (result.issue !== undefined) { issue = { ...result.issue, recordOrdinal: records }; return false; }
    if (result.value !== undefined) projected.push(result.value);
    return true;
  };
  try {
    readLoop: while (position < opened.before.size) {
      const remaining = opened.before.size - position;
      const result = await opened.handle.read(buffer, 0, Math.min(buffer.length, remaining), position);
      if (result.bytesRead === 0) throw new SecureIoError("input-truncated");
      hash.update(buffer.subarray(0, result.bytesRead));
      position += result.bytesRead;
      let start = 0;
      for (let index = 0; index < result.bytesRead; index += 1) {
        if (buffer[index] !== 10) continue;
        const segment = Buffer.from(buffer.subarray(start, index));
        const length = pendingBytes + segment.length;
        if (length > limits.maxLineBytes) { issue = { code: "line-byte-budget-exceeded", recordOrdinal: records + 1, pointer: null }; break readLoop; }
        const line = chunks.length === 0 ? segment : Buffer.concat([...chunks, segment], length);
        chunks.length = 0; pendingBytes = 0;
        if (!consume(line)) break readLoop;
        start = index + 1;
      }
      if (issue !== undefined) break;
      if (start < result.bytesRead) {
        const remainder = Buffer.from(buffer.subarray(start, result.bytesRead));
        pendingBytes += remainder.length;
        if (pendingBytes > limits.maxLineBytes) { issue = { code: "line-byte-budget-exceeded", recordOrdinal: records + 1, pointer: null }; break; }
        chunks.push(remainder);
      }
    }
    if (issue === undefined && pendingBytes > 0) consume(Buffer.concat(chunks, pendingBytes));
    await verifyAfter(opened.absolutePath, opened.before, opened.handle);
  } catch (error) {
    issue = { code: error instanceof SecureIoError ? error.code : "input-read-failed", recordOrdinal: null, pointer: null };
  } finally {
    await opened.handle.close();
  }
  return { projected, bytes: position, records, digest: `sha256:${hash.digest("hex")}`, projectedBytes, projectionWorkBytes, ...(issue === undefined ? {} : { issue }), identity: opened.before, realPath: resolved };
}

async function safeOutput(filePath: string): Promise<{ target: string; parent: string }> {
  const absolute = path.resolve(filePath);
  const parentPath = path.dirname(absolute);
  await rejectSymlinkComponents(parentPath, "directory");
  const parent = await realpath(parentPath);
  const target = path.join(parent, path.basename(absolute));
  await rejectSymlinkComponents(target, "file", true);
  try { await lstat(target); throw new SecureIoError("output-exists"); } catch (error) {
    if (error instanceof SecureIoError) throw error;
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw new SecureIoError("output-target-unavailable");
  }
  return { target, parent };
}

export async function writeBufferCreateOnly(filePath: string, data: Buffer, mode = 0o600): Promise<void> {
  const { target, parent } = await safeOutput(filePath);
  const temporary = path.join(parent, `.holdout-witness-${process.pid}-${randomBytes(8).toString("hex")}-${randomBytes(32).toString("hex")}.tmp`);
  let handle;
  let published = false;
  const privateOutput = (mode & 0o077) === 0;
  try {
    handle = await open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, mode);
    if (privateOutput) {
      if (process.platform === "win32") await hardenPrivatePath(temporary, false);
      else await chmod(temporary, 0o600);
    }
    await handle.writeFile(data);
    await handle.sync();
    await handle.close(); handle = undefined;
    if (privateOutput) {
      if (process.platform === "win32") await verifyPrivateWindowsPath(temporary, false);
      else await verifyPrivatePosixPath(temporary, false);
    }
    try {
      await link(temporary, target);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "EEXIST") throw new SecureIoError("output-exists");
      if (code === "EPERM" || code === "EACCES" || code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "EINVAL" || code === "EXDEV") throw new SecureIoError("atomic-create-only-unsupported");
      throw error;
    }
    published = true;
    await fsyncDirectory(parent);
    await rm(temporary, { force: true });
    if (privateOutput) {
      if (process.platform === "win32") await verifyPrivateWindowsPath(target, false);
      else await verifyPrivatePosixPath(target, false);
    }
    await fsyncDirectory(parent);
  } catch (error) {
    await handle?.close().catch(() => undefined);
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      await rm(temporary, { force: true }).catch(() => undefined);
      throw new SecureIoError("output-exists");
    }
    await rm(temporary, { force: true }).catch(() => undefined);
    if (error instanceof SecureIoError) throw error;
    throw new SecureIoError("output-write-failed");
  } finally {
    await rm(temporary, { force: true }).catch(() => undefined);
  }
}

export async function writeJsonCreateOnly(filePath: string, value: unknown, mode = 0o600): Promise<void> {
  await writeBufferCreateOnly(filePath, Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8"), mode);
}

export async function ensurePrivateDirectoryCreateOnly(directoryPath: string): Promise<string> {
  const absolute = path.resolve(directoryPath);
  const parentPath = path.dirname(absolute);
  await rejectSymlinkComponents(parentPath, "directory");
  try { await mkdir(absolute, { recursive: false, mode: 0o700 }); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new SecureIoError("output-exists");
    throw new SecureIoError("directory-create-failed");
  }
  try {
    await rejectSymlinkComponents(absolute, "directory");
    if (process.platform === "win32") await hardenPrivatePath(absolute, true);
    else {
      await chmod(absolute, 0o700);
      await verifyPrivatePosixPath(absolute, true);
    }
    await fsyncDirectory(await realpath(parentPath));
    return realpath(absolute);
  } catch (error) {
    await rm(absolute, { recursive: true, force: true }).catch(() => undefined);
    throw error;
  }
}

export async function ensureExistingPrivateDirectory(directoryPath: string): Promise<string> {
  await rejectSymlinkComponents(path.resolve(directoryPath), "directory");
  const resolved = await realpath(directoryPath);
  if (process.platform === "win32") await verifyPrivateWindowsPath(resolved, true);
  else await verifyPrivatePosixPath(resolved, true);
  return resolved;
}

export async function ensureExistingPrivateFile(filePath: string): Promise<string> {
  await rejectSymlinkComponents(path.resolve(filePath), "file");
  const resolved = await realpath(filePath);
  if (process.platform === "win32") await verifyPrivateWindowsPath(resolved, false);
  else await verifyPrivatePosixPath(resolved, false);
  return resolved;
}

export async function listClaimFiles(directoryPath: string): Promise<string[]> {
  const directory = await ensureExistingPrivateDirectory(directoryPath);
  const files: string[] = [];
  const entries: Array<{ name: string; isFile(): boolean }> = [];
  const stream = await opendir(directory);
  for await (const entry of stream) {
    entries.push(entry);
    if (entries.length > MAX_CLAIM_DIRECTORY_ENTRIES) throw new SecureIoError("claim-directory-budget-exceeded");
  }
  const claims = new Map<string, string[]>();
  const temporaries = new Map<string, string[]>();
  const identities = new Map<string, { dev: bigint; ino: bigint; nlink: bigint }>();
  for (const entry of entries.sort((left, right) => compareCodeUnits(left.name, right.name))) {
    const temporary = /^\.holdout-witness-[0-9]+-[a-z0-9]+-[a-f0-9]{64}\.tmp$/.test(entry.name);
    const claim = /^sha256-[a-f0-9]{64}\.json$/.test(entry.name);
    if ((!temporary && !claim) || !entry.isFile()) throw new SecureIoError("invalid-claim-file");
    const candidate = path.join(directory, entry.name);
    const value = await lstat(candidate, { bigint: true });
    if (!value.isFile() || value.isSymbolicLink()) throw new SecureIoError("claim-file-rejected");
    const key = `${value.dev}:${value.ino}`;
    identities.set(candidate, { dev: value.dev, ino: value.ino, nlink: value.nlink });
    const collection = temporary ? temporaries : claims;
    collection.set(key, [...(collection.get(key) ?? []), candidate]);
  }
  for (const [key, claimPaths] of claims) {
    if (claimPaths.length !== 1) throw new SecureIoError("claim-file-rejected");
    const claimPath = claimPaths[0] as string;
    const temporaryPaths = temporaries.get(key) ?? [];
    if (temporaryPaths.length === 0) {
      try { files.push(await ensureExistingPrivateFile(claimPath)); } catch (error) {
        if (error instanceof SecureIoError && (error.code === "not-regular-file" || error.code === "multiple-hardlinks-rejected")) throw error;
        throw new SecureIoError("claim-file-rejected");
      }
      continue;
    }
    if (temporaryPaths.length !== 1 || identities.get(claimPath)?.nlink !== 2n) throw new SecureIoError("claim-file-rejected");
    await removeCrashResidualClaimLink(claimPath, temporaryPaths[0] as string);
    files.push(await ensureExistingPrivateFile(claimPath));
  }
  for (const key of temporaries.keys()) if (!claims.has(key) && (temporaries.get(key)?.length ?? 0) !== 1) throw new SecureIoError("claim-file-rejected");
  return files;
}

const CLAIM_TEMPORARY_NAME = /^\.holdout-witness-[0-9]+-[a-z0-9]+-[a-f0-9]{64}\.tmp$/;

async function assertCrashResidualClaimLink(claimPath: string, temporaryPath: string): Promise<void> {
  const claim = await lstat(claimPath, { bigint: true });
  const temporary = await lstat(temporaryPath, { bigint: true });
  if (!claim.isFile() || claim.isSymbolicLink() || !temporary.isFile() || temporary.isSymbolicLink() || claim.dev !== temporary.dev || claim.ino !== temporary.ino || claim.nlink !== 2n || temporary.nlink !== 2n || !CLAIM_TEMPORARY_NAME.test(path.basename(temporaryPath)) || path.dirname(claimPath) !== path.dirname(temporaryPath)) throw new SecureIoError("claim-file-rejected");
  if (process.platform === "win32") {
    await verifyPrivateWindowsAcl(claimPath, await windowsSid(), false);
    await verifyPrivateWindowsAcl(temporaryPath, await windowsSid(), false);
  } else {
    const currentUid = typeof process.getuid === "function" ? process.getuid() : undefined;
    if (currentUid === undefined || claim.uid !== BigInt(currentUid) || temporary.uid !== BigInt(currentUid)) throw new SecureIoError("private-path-owner-mismatch");
    if ((Number(claim.mode) & 0o7777) !== 0o600 || (Number(temporary.mode) & 0o7777) !== 0o600) throw new SecureIoError("private-path-permission-mismatch");
  }
}

async function removeCrashResidualClaimLink(claimPath: string, temporaryPath: string): Promise<void> {
  await assertCrashResidualClaimLink(claimPath, temporaryPath);
  await rm(temporaryPath);
  await fsyncDirectory(path.dirname(claimPath));
}

export async function preparePrivateClaimForRead(claimPath: string): Promise<{ path: string; residualPath?: string }> {
  const absolute = path.resolve(claimPath);
  await rejectSymlinkComponents(absolute, "file");
  const value = await lstat(absolute, { bigint: true });
  if (!value.isFile() || value.isSymbolicLink()) throw new SecureIoError("not-regular-file");
  if (value.nlink === 1n) return { path: absolute };
  if (value.nlink !== 2n || !/^sha256-[a-f0-9]{64}\.json$/.test(path.basename(absolute))) throw new SecureIoError("multiple-hardlinks-rejected");
  const matches: string[] = [];
  const stream = await opendir(path.dirname(absolute));
  let entriesRead = 0;
  for await (const entry of stream) {
    entriesRead += 1;
    if (entriesRead > MAX_CLAIM_DIRECTORY_ENTRIES) throw new SecureIoError("claim-directory-budget-exceeded");
    if (!entry.isFile() || !CLAIM_TEMPORARY_NAME.test(entry.name)) continue;
    const candidate = path.join(path.dirname(absolute), entry.name);
    const temporary = await lstat(candidate, { bigint: true }).catch(() => undefined);
    if (temporary !== undefined && temporary.isFile() && !temporary.isSymbolicLink() && temporary.dev === value.dev && temporary.ino === value.ino) matches.push(candidate);
    if (matches.length > 1) throw new SecureIoError("claim-file-rejected");
  }
  if (matches.length !== 1) throw new SecureIoError("multiple-hardlinks-rejected");
  await assertCrashResidualClaimLink(absolute, matches[0] as string);
  return { path: absolute, residualPath: matches[0] as string };
}

export async function finalizePrivateClaimRead(claimPath: string, residualPath: string | undefined): Promise<void> {
  if (residualPath === undefined) return;
  await removeCrashResidualClaimLink(path.resolve(claimPath), path.resolve(residualPath));
  await ensureExistingPrivateFile(claimPath);
}

export async function fileIdentity(filePath: string): Promise<{ realPath: string; dev: string; ino: string }> {
  await rejectSymlinkComponents(path.resolve(filePath), "file");
  const realPath = await realpath(filePath);
  const value = await stat(realPath, { bigint: true });
  if (!value.isFile()) throw new SecureIoError("not-regular-file");
  return { realPath, dev: value.dev.toString(), ino: value.ino.toString() };
}

export async function securePathExists(filePath: string): Promise<boolean> {
  const absolute = path.resolve(filePath);
  const parentPath = path.dirname(absolute);
  await rejectSymlinkComponents(parentPath, "directory");
  try {
    await rejectSymlinkComponents(absolute, "file");
    return true;
  } catch (error) {
    if (error instanceof SecureIoError && error.code === "input-unavailable") return false;
    throw error;
  }
}

function normalizedPath(value: string): string {
  const resolved = path.resolve(value);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function pathsOverlap(left: string, right: string): boolean {
  const normalizedLeft = normalizedPath(left);
  const normalizedRight = normalizedPath(right);
  const relative = path.relative(normalizedLeft, normalizedRight);
  const reverse = path.relative(normalizedRight, normalizedLeft);
  const contained = (value: string): boolean => value === "" || (!path.isAbsolute(value) && value !== ".." && !value.startsWith(`..${path.sep}`));
  return contained(relative) || contained(reverse);
}

export function assertNoDirectoryContainment(entries: Array<{ leftLabel: string; leftPath: string; rightLabel: string; rightPath: string }>): void {
  for (const entry of entries) if (pathsOverlap(entry.leftPath, entry.rightPath)) throw new SecureIoError(`path-containment:${entry.leftLabel}:${entry.rightLabel}`);
}

export async function assertNoPathAliases(paths: Array<{ label: string; path: string; mayBeMissing?: boolean }>): Promise<void> {
  const seenPaths = new Map<string, string>();
  const seenInodes = new Map<string, string>();
  for (const entry of paths) {
    const absolute = path.resolve(entry.path);
    const key = process.platform === "win32" ? absolute.toLowerCase() : absolute;
    const previousPath = seenPaths.get(key);
    if (previousPath !== undefined) throw new SecureIoError(`path-alias:${previousPath}:${entry.label}`);
    seenPaths.set(key, entry.label);
    try {
      const identity = await fileIdentity(entry.path);
      const inodeKey = `${identity.dev}:${identity.ino}`;
      const previousInode = seenInodes.get(inodeKey);
      if (previousInode !== undefined) throw new SecureIoError(`physical-alias:${previousInode}:${entry.label}`);
      seenInodes.set(inodeKey, entry.label);
    } catch (error) {
      if (entry.mayBeMissing === true && error instanceof SecureIoError && error.code === "input-unavailable") continue;
      throw error;
    }
  }
}
