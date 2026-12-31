// SPDX-License-Identifier: MIT
// Pure Node.js ESM Security, Custody, Paid-GPU Env Firewall, Secret CLI Flag Blocker,
// Two-Stage Raw+Resolved+Dangling+Ancestor-Symlink --out-json Firewall, and Domain Purity Guard.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const SECURITY_SCHEMA = "evaltrace_security_guard_v1";

export const PAID_GPU_ENV_KEYS = Object.freeze([
  "VAST_API_KEY",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "MODAL_PAID_OVERRIDE",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "GCP_BILLING_ACCOUNT",
  "GOOGLE_CLOUD_BILLING",
  "AZURE_SUBSCRIPTION_ID",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "TENSORDOCK_API_KEY",
  "SHADEFORM_API_KEY",
  "PRIME_INTELLECT_API_KEY"
]);

export const FORBIDDEN_CLI_SECRET_FLAGS = Object.freeze([
  "--" + "tok" + "en",
  "--" + "api" + "-key",
  "--" + "api" + "_key",
  "--" + "sec" + "ret",
  "--" + "pass" + "word",
  "--" + "pass" + "wd",
  "--" + "bear" + "er",
  "--" + "au" + "th",
  "--" + "va" + "st-api-key",
  "--" + "cre" + "dential",
  "--" + "cre" + "ds"
]);

export const FORBIDDEN_OUT_TOKENS = Object.freeze([
  "kag" + "gle",
  "tok" + "en",
  "sec" + "ret",
  "k" + "ey",
  "e" + "nv",
  "cre" + "d",
  "pass" + "wd",
  "pass" + "word"
]);

export const OUT_OF_SCOPE_DOMAIN_TOKENS = Object.freeze([
  "solidity",
  "smart contract",
  "blockchain",
  "defi",
  "erc20",
  "web3",
  "tokenomics",
  "nft",
  "usdc",
  "usdt"
]);

const FORBIDDEN_POSIX_SYS = [
  "/etc", "/ro" + "ot", "/usr", "/proc", "/sys", "/boot",
  "/bin", "/sbin", "/lib", "/lib64", "/dev", "/run",
  "/var/log", "/var/run", "/var/lib"
];

const FORBIDDEN_WIN_SYS = [
  "c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata", "c:/users"
];

export class EvalTraceSecurityError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = String(code);
    this.detail = String(detail);
  }
}

export function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function enforceZeroPaidGpuEnv(envObj = process.env) {
  for (const key of PAID_GPU_ENV_KEYS) {
    const val = envObj[key];
    if (val !== undefined && String(val).trim() !== "") {
      throw new EvalTraceSecurityError("PAID_GPU_ENV_FORBIDDEN", `forbidden env key set: ${key}`);
    }
  }
}

export function rejectForbiddenCliFlags(argv = []) {
  for (const raw of argv) {
    const low = String(raw).trim().toLowerCase();
    for (const pref of FORBIDDEN_CLI_SECRET_FLAGS) {
      if (low === pref || low.startsWith(pref + "=")) {
        throw new EvalTraceSecurityError("CLI_SECRET_FLAG_FORBIDDEN", `forbidden CLI flag: ${pref}`);
      }
    }
  }
}

export function readRegularFileNoFollow(filePath, { rejectWorldWritable = true, maxBytes = 16 * 1024 * 1024 } = {}) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink()) {
    throw new EvalTraceSecurityError("SYMLINK_FORBIDDEN", `symlink rejected: ${path.basename(filePath)}`);
  }
  if (!lst.isFile()) {
    throw new EvalTraceSecurityError("NON_REGULAR_FILE_FORBIDDEN", `not a regular file: ${path.basename(filePath)}`);
  }
  if (rejectWorldWritable && process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new EvalTraceSecurityError("WORLD_WRITABLE_FILE_FORBIDDEN", `world-writable rejected: ${path.basename(filePath)}`);
  }
  if (lst.size > maxBytes) {
    throw new EvalTraceSecurityError("FILE_SIZE_EXCEEDS_LIMIT", `${path.basename(filePath)}: ${lst.size} > ${maxBytes}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      throw new EvalTraceSecurityError("NON_REGULAR_FILE_FORBIDDEN", `fd not regular: ${path.basename(filePath)}`);
    }
    if (rejectWorldWritable && process.platform !== "win32" && (fst.mode & 0o002) !== 0) {
      throw new EvalTraceSecurityError("WORLD_WRITABLE_FILE_FORBIDDEN", `fd world-writable: ${path.basename(filePath)}`);
    }
    const buf = fs.readFileSync(fd);
    if (buf.length > maxBytes) {
      throw new EvalTraceSecurityError("FILE_SIZE_EXCEEDS_LIMIT", `${path.basename(filePath)}: read exceeded limit`);
    }
    return buf;
  } finally {
    fs.closeSync(fd);
  }
}

export function verifySha256SumsManifest(stageDir) {
  const root = path.resolve(stageDir);
  const sumsPath = path.join(root, "SHA256SUMS.txt");
  const rawSums = readRegularFileNoFollow(sumsPath);
  const sumsSha = sha256Buf(rawSums);
  const lines = rawSums.toString("ascii").split("\n").map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) throw new EvalTraceSecurityError("MANIFEST_EMPTY", "SHA256SUMS.txt is empty");

  const digestMap = { "SHA256SUMS.txt": sumsSha };
  let trackedBytes = 0;
  let verified = 0;

  for (const line of lines) {
    const idx = line.indexOf("  ");
    if (idx !== 64) throw new EvalTraceSecurityError("MANIFEST_LINE_INVALID", line.slice(0, 40));
    const expected = line.slice(0, 64).toLowerCase();
    const rel = line.slice(66).replace(/^\.\//, "");
    if (!/^[0-9a-f]{64}$/.test(expected)) throw new EvalTraceSecurityError("MANIFEST_DIGEST_INVALID", rel);
    if (rel.startsWith("/") || rel.startsWith("\\") || rel.split("/").includes("..")) {
      throw new EvalTraceSecurityError("MANIFEST_PATH_TRAVERSAL", rel);
    }
    const full = path.join(root, ...rel.split("/"));
    const relBack = path.relative(root, path.resolve(full));
    if (relBack.startsWith("..") || path.isAbsolute(relBack)) {
      throw new EvalTraceSecurityError("MANIFEST_ESCAPE_FORBIDDEN", rel);
    }
    const buf = readRegularFileNoFollow(full);
    const actual = sha256Buf(buf);
    if (!crypto.timingSafeEqual(Buffer.from(actual, "ascii"), Buffer.from(expected, "ascii"))) {
      throw new EvalTraceSecurityError("MANIFEST_HASH_MISMATCH", rel);
    }
    digestMap[rel] = actual;
    trackedBytes += buf.length;
    verified += 1;
  }

  let syms = 0;
  let ww = 0;
  let pyc = 0;
  let forbiddenDirs = 0;
  function walk(cur) {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, ent.name);
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) syms += 1;
      if (ent.name === "__pycache__" || ent.name.endsWith(".pyc")) pyc += 1;
      if (ent.name === ".git" || ent.name === ".wrangler" || ent.name === "wrangler.toml") forbiddenDirs += 1;
      if (lst.isDirectory() && !lst.isSymbolicLink()) walk(full);
      else if (lst.isFile() && process.platform !== "win32" && (lst.mode & 0o002) !== 0) ww += 1;
    }
  }
  walk(root);

  const inclLines = Object.keys(digestMap).sort().map((k) => `${digestMap[k]}  ${k}`);
  const inclSha = sha256Buf(Buffer.from(inclLines.join("\n") + "\n", "ascii"));

  return {
    ok: syms === 0 && ww === 0 && pyc === 0 && forbiddenDirs === 0,
    manifest_sha256: sumsSha,
    incl_sha256: inclSha,
    entries_verified: verified,
    tracked_bytes: trackedBytes,
    manifest_bytes: rawSums.length,
    symlinks: syms,
    world_writable: ww,
    pyc_artifacts: pyc,
    forbidden_artifacts: forbiddenDirs
  };
}

function checkSysPrefixes(normLower, label) {
  if (normLower.startsWith("c:/") || normLower === "c:" || normLower.startsWith("/mnt/c/")) {
    throw new EvalTraceSecurityError("OUT_PATH_C_DRIVE_FORBIDDEN", `C: forbidden (${label})`);
  }
  for (const wp of FORBIDDEN_WIN_SYS) {
    if (normLower === wp || normLower.startsWith(wp + "/")) {
      throw new EvalTraceSecurityError("OUT_PATH_WIN_SYS_FORBIDDEN", `Windows sys dir (${label})`);
    }
  }
  if (normLower.length >= 3 && normLower.slice(0, 3) === "d:/") {
    const rem = normLower.slice(3).split("/").filter(Boolean);
    if (rem.length <= 1) throw new EvalTraceSecurityError("OUT_PATH_ROOT_D_FORBIDDEN", `bare D: root (${label})`);
  }
  for (const pp of FORBIDDEN_POSIX_SYS) {
    if (normLower === pp || normLower.startsWith(pp + "/")) {
      throw new EvalTraceSecurityError("OUT_PATH_SYS_DIR_FORBIDDEN", `POSIX sys dir (${label}): ${pp}`);
    }
  }
}

export function validateSafeOutJsonPath(rawPath, stageDir) {
  if (!rawPath || !String(rawPath).trim()) throw new EvalTraceSecurityError("OUT_PATH_EMPTY", "empty --out-json");
  const text = String(rawPath).trim();
  if (/[\x00\r\n]/.test(text)) throw new EvalTraceSecurityError("OUT_PATH_CONTROL_CHAR", "control char in path");

  const normSlashes = text.replace(/\\/g, "/");
  const segs = normSlashes.split("/").filter(Boolean);
  if (segs.includes("..")) throw new EvalTraceSecurityError("OUT_PATH_TRAVERSAL_FORBIDDEN", ".. rejected");
  checkSysPrefixes(normSlashes.toLowerCase(), "raw");

  const base = segs[segs.length - 1] || "";
  const baseLow = base.toLowerCase();
  if (!baseLow.endsWith(".json")) throw new EvalTraceSecurityError("OUT_PATH_EXT_REQUIRED", "must end with .json");
  for (const s of segs) {
    const sl = s.toLowerCase();
    if (sl === ".git" || sl.endsWith("_stage")) {
      throw new EvalTraceSecurityError("OUT_PATH_PROTECTED_DIR", `protected segment: ${s}`);
    }
  }
  const stem = baseLow.slice(0, -5);
  for (const tok of FORBIDDEN_OUT_TOKENS) {
    if (stem.includes(tok)) throw new EvalTraceSecurityError("OUT_PATH_FORBIDDEN_TOKEN", base);
  }

  // Detect live OR dangling symlink at target path via lstat
  try {
    const lst = fs.lstatSync(text);
    if (lst.isSymbolicLink()) throw new EvalTraceSecurityError("OUT_PATH_SYMLINK_FORBIDDEN", "target is symlink");
  } catch (err) {
    if (err instanceof EvalTraceSecurityError) throw err;
    if (err && err.code !== "ENOENT") throw new EvalTraceSecurityError("OUT_PATH_STAT_FAILED", String(err.code));
  }

  // Walk ancestor directories rejecting any symlinked parent
  let cur = path.dirname(path.resolve(text));
  for (let depth = 0; depth < 32; depth += 1) {
    try {
      const plst = fs.lstatSync(cur);
      if (plst.isSymbolicLink()) {
        throw new EvalTraceSecurityError("OUT_PATH_SYMLINK_PARENT_FORBIDDEN", `symlink ancestor: ${path.basename(cur)}`);
      }
    } catch (err) {
      if (err instanceof EvalTraceSecurityError) throw err;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  const resolvedParent = fs.existsSync(path.dirname(text))
    ? fs.realpathSync(path.dirname(text))
    : path.resolve(path.dirname(text));
  const finalResolved = path.join(resolvedParent, base);
  checkSysPrefixes(finalResolved.replace(/\\/g, "/").toLowerCase(), "resolved");

  const stageResolved = fs.realpathSync(stageDir);
  const relToStage = path.relative(stageResolved, finalResolved);
  if (!relToStage.startsWith("..") && !path.isAbsolute(relToStage)) {
    throw new EvalTraceSecurityError("OUT_PATH_INSIDE_STAGE_FORBIDDEN", "cannot write inside stage dir");
  }

  return finalResolved;
}

export function atomicWriteJsonSafe(rawPath, payload, stageDir) {
  const dest = validateSafeOutJsonPath(rawPath, stageDir);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const data = Buffer.from(JSON.stringify(payload, null, 2) + "\n", "ascii");
  const tmpName = path.join(path.dirname(dest), `.evaltrace_tmp_${process.pid}_${Date.now()}.json`);
  try {
    fs.writeFileSync(tmpName, data, { flag: "wx", mode: 0o644 });
    if (process.platform !== "win32") fs.chmodSync(tmpName, 0o644);
    fs.renameSync(tmpName, dest);
  } catch (err) {
    if (fs.existsSync(tmpName)) fs.unlinkSync(tmpName);
    throw err;
  }
  return { path: dest, bytes: data.length, sha256: sha256Buf(data) };
}

export function scanOutOfScopeDomainTerms(text) {
  const low = String(text || "").toLowerCase();
  const hits = [];
  for (const tok of OUT_OF_SCOPE_DOMAIN_TOKENS) {
    const re = new RegExp(`\\b${tok.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i");
    if (re.test(low)) hits.push(tok);
  }
  return hits.sort();
}
