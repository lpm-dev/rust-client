const fs = require("fs");
const moduleApi = require("module");
const path = require("path");
const { pathToFileURL, fileURLToPath } = require("url");

// Needed only when a transform runs or hashes cache keys, so plain-JS workspace
// child processes never pay crypto/worker/child_process startup cost.
let cryptoModule = null;
let childProcessModule = null;
let workerThreadsModule = null;
function cryptoMod() {
  if (cryptoModule === null) {
    cryptoModule = require("node:crypto");
  }
  return cryptoModule;
}
function childProcess() {
  if (childProcessModule === null) {
    childProcessModule = require("child_process");
  }
  return childProcessModule;
}
function workerThreads() {
  if (workerThreadsModule === null) {
    workerThreadsModule = require("worker_threads");
  }
  return workerThreadsModule;
}

const RUNTIME_VERSION = "6";
const TRANSFORM_PROTOCOL_VERSION = 1;
const RAW_CACHE_META_VERSION = 1;
const RAW_CACHE_TRAILER_PREFIX = "\n//# lpmCacheMeta=";
const RAW_CACHE_TRAILER_PREFIX_BUF = Buffer.from(RAW_CACHE_TRAILER_PREFIX, "utf8");
const STAT_INDEX_SCHEMA_VERSION = 1;
const STAT_INDEX_MAX_BYTES = 4 * 1024 * 1024;
const STAT_INDEX_MAX_ENTRIES = 4096;
const STAT_INDEX_FLUSH_DEBOUNCE_MS = 500;
const RACILY_CLEAN_GUARD_MS = 2500;
const CACHE_KEY_RE = /^[0-9a-f]{64}$/;
const STAT_CACHE_ENABLED = process.env.LPM_TS_RUNTIME_STAT_CACHE !== "0";
const TS_EXT_RE = /\.(?:ts|tsx|mts|cts)$/;
const TS_URL_EXT_RE = /\.(?:ts|tsx|mts|cts)(?:[?#]|$)/;
const JS_EXTS = [".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json"];
const WORKSPACE_TS_EXTS = [".ts", ".tsx", ".mts", ".cts"];
const PROJECT_DIR = path.resolve(process.env.LPM_TS_RUNTIME_PROJECT_DIR || process.cwd());
const WORKSPACE_ROOT_RAW = process.env.LPM_TS_RUNTIME_WORKSPACE_ROOT || "";
const OPTIONAL_LOADER = process.env.LPM_TS_RUNTIME_OPTIONAL === "1";
const WORKSPACE_ROOT = WORKSPACE_ROOT_RAW ? safeRealpath(WORKSPACE_ROOT_RAW) : null;
const CACHE_DIR =
  process.env.LPM_TS_RUNTIME_CACHE_DIR ||
  path.join(PROJECT_DIR, ".lpm", "exec-ts-runtime-cache");
const RAW_CACHE_DIR = path.join(CACHE_DIR, "raw");
const TRANSFORMER = process.env.LPM_TS_RUNTIME_TRANSFORMER;
const WORKER_PATH = path.join(__dirname, "lpm-ts-runtime-worker.cjs");
const TRACE_ENABLED = process.env.LPM_TS_RUNTIME_TRACE === "1";
let TRACE_FILE = TRACE_ENABLED ? process.env.LPM_TS_RUNTIME_TRACE_FILE : "";
const MAX_TRANSFORM_OUTPUT_BYTES = 64 * 1024 * 1024;
const PERSISTENT_TRANSFORM_TIMEOUT_MS = 120 * 1000;
const INLINE_REQUEST_BUFFER_BYTES = 256 * 1024;
const INLINE_RESPONSE_BUFFER_BYTES = 4 * 1024 * 1024;
const STATE_IDLE = 0;
const STATE_REQUEST = 1;
const STATE_RESPONSE = 2;
const MODE_NONE = 0;
const MODE_INLINE = 1;
const MODE_FILE = 2;
const CONTROL_STATE = 0;
const CONTROL_REQUEST_ID = 1;
const CONTROL_SHUTDOWN = 2;
const CONTROL_REQUEST_MODE = 3;
const CONTROL_REQUEST_BYTES = 4;
const CONTROL_RESPONSE_MODE = 5;
const CONTROL_RESPONSE_BYTES = 6;

let persistentTransformClient = null;
let persistentTransformUnavailable = false;
let traceFd = null;

function stripWindowsExtendedPrefix(p) {
  if (typeof p !== "string") {
    return p;
  }
  if (p.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${p.slice(8)}`;
  }
  if (p.startsWith("\\\\?\\") && /^[A-Za-z]:/.test(p.slice(4, 6))) {
    return p.slice(4);
  }
  return p;
}

function safeRealpath(p) {
  try {
    return stripWindowsExtendedPrefix(fs.realpathSync(p));
  } catch (_error) {
    return stripWindowsExtendedPrefix(path.resolve(p));
  }
}

function isInsideWorkspaceSource(filePath) {
  if (!WORKSPACE_ROOT) {
    return true;
  }
  const real = safeRealpath(filePath);
  const rel = path.relative(WORKSPACE_ROOT, real);
  if (rel === "") {
    return true;
  }
  if (rel === ".." || rel.startsWith("../") || rel.startsWith("..\\") || path.isAbsolute(rel)) {
    return false;
  }
  const segments = rel.split(/[\\/]/);
  for (let i = 0; i < segments.length; i += 1) {
    if (segments[i].toLowerCase() === "node_modules") {
      return false;
    }
  }
  return true;
}

function isExternalTsRunnerModuleSpec(spec) {
  if (!spec) {
    return false;
  }
  const lower = String(spec).trim().replace(/^["']|["']$/g, "").toLowerCase();
  if (
    lower === "tsx" ||
    lower === "ts-node" ||
    lower === "ts-node/register" ||
    lower === "ts-node/esm" ||
    lower === "@swc-node/register" ||
    lower.startsWith("tsx/") ||
    lower.startsWith("ts-node/") ||
    lower.startsWith("@swc-node/register/")
  ) {
    return true;
  }
  return /(?:^|[\\/])node_modules[\\/](?:tsx|ts-node|@swc-node[\\/]register)(?:[\\/]|$)/.test(lower);
}

function isExternalTsRunnerFlag(flag) {
  return (
    flag === "--import" ||
    flag === "--require" ||
    flag === "-r" ||
    flag === "--loader" ||
    flag === "--experimental-loader"
  );
}

function tokenizeNodeOptions(raw) {
  if (!raw || typeof raw !== "string") {
    return [];
  }
  const tokens = [];
  let current = "";
  let quote = null;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\" && i + 1 < raw.length && quote === '"') {
        i += 1;
        current += raw[i];
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      quote = ch;
    } else if (ch === " ") {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function argvHasExternalTsRunner(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = String(argv[i]);
    if (isExternalTsRunnerFlag(arg)) {
      if (i + 1 < argv.length && isExternalTsRunnerModuleSpec(argv[i + 1])) {
        return true;
      }
      i += 1;
      continue;
    }
    const eqIdx = arg.indexOf("=");
    if (eqIdx !== -1) {
      const flag = arg.slice(0, eqIdx);
      if (isExternalTsRunnerFlag(flag) && isExternalTsRunnerModuleSpec(arg.slice(eqIdx + 1))) {
        return true;
      }
    }
  }
  return false;
}

function isExternalTsRunner() {
  const execArgv = Array.isArray(process.execArgv) ? process.execArgv : [];
  if (argvHasExternalTsRunner(execArgv)) {
    return true;
  }
  if (
    typeof process.env.NODE_OPTIONS === "string" &&
    process.env.NODE_OPTIONS.length > 0 &&
    argvHasExternalTsRunner(tokenizeNodeOptions(process.env.NODE_OPTIONS))
  ) {
    return true;
  }
  const entry = typeof process.argv[1] === "string" ? process.argv[1].toLowerCase() : "";
  if (
    /(?:^|[\\/])node_modules[\\/]\.bin[\\/](?:tsx|ts-node)(?:\.(?:mjs|cjs|js|cmd|exe))?$/.test(entry) ||
    /(?:^|[\\/])node_modules[\\/](?:tsx|ts-node)[\\/]/.test(entry)
  ) {
    return true;
  }
  return false;
}

function resolveWorkspaceTsFallback(specifier, parentURL) {
  if (!parentURL || !parentURL.startsWith("file:")) {
    return null;
  }
  const parentFile = fileURLToPath(parentURL);
  if (!TS_EXT_RE.test(parentFile) || !isInsideWorkspaceSource(parentFile)) {
    return null;
  }
  if (
    !(
      specifier.startsWith("./") ||
      specifier.startsWith("../") ||
      specifier === "." ||
      specifier === ".."
    )
  ) {
    return null;
  }
  let clean = specifier;
  let suffix = "";
  const queryIdx = clean.indexOf("?");
  const hashIdx = clean.indexOf("#");
  const cutIdx =
    queryIdx === -1 ? hashIdx : hashIdx === -1 ? queryIdx : Math.min(queryIdx, hashIdx);
  if (cutIdx !== -1) {
    suffix = clean.slice(cutIdx);
    clean = clean.slice(0, cutIdx);
  }
  try {
    clean = decodeURIComponent(clean);
  } catch (_decodeErr) {
    // Keep raw specifier if not valid percent-encoding.
  }
  const base = path.resolve(path.dirname(parentFile), clean);
  const candidates = [];
  const lower = base.toLowerCase();
  if (lower.endsWith(".js")) {
    const stem = base.slice(0, -3);
    candidates.push(`${stem}.ts`, `${stem}.tsx`);
  } else if (lower.endsWith(".mjs")) {
    candidates.push(`${base.slice(0, -4)}.mts`);
  } else if (lower.endsWith(".cjs")) {
    candidates.push(`${base.slice(0, -4)}.cts`);
  } else if (lower.endsWith(".jsx")) {
    candidates.push(`${base.slice(0, -4)}.tsx`);
  } else {
    for (let i = 0; i < WORKSPACE_TS_EXTS.length; i += 1) {
      candidates.push(`${base}${WORKSPACE_TS_EXTS[i]}`);
    }
    for (let i = 0; i < WORKSPACE_TS_EXTS.length; i += 1) {
      candidates.push(path.join(base, `index${WORKSPACE_TS_EXTS[i]}`));
    }
  }
  for (let i = 0; i < candidates.length; i += 1) {
    const candidate = candidates[i];
    const st = statNoThrow(candidate);
    if (st && st.isFile() && isInsideWorkspaceSource(candidate)) {
      return `${pathToFileURL(candidate).href}${suffix}`;
    }
  }
  return null;
}

if (OPTIONAL_LOADER && WORKSPACE_ROOT && isExternalTsRunner()) {
  module.exports = {};
  return;
}

if (typeof moduleApi.registerHooks !== "function") {
  if (OPTIONAL_LOADER) {
    module.exports = {};
    return;
  }
  throw new Error("LPM TS runtime requires Node.js module.registerHooks support. Run `lpm use node@22.18+`.");
}

if (!TRANSFORMER) {
  if (OPTIONAL_LOADER) {
    module.exports = {};
    return;
  }
  throw new Error("LPM TS runtime could not find its OXC transformer helper. Run this file through `lpm exec`.");
}

if (
  process.env.LPM_TS_RUNTIME_PROTOCOL_VERSION &&
  Number(process.env.LPM_TS_RUNTIME_PROTOCOL_VERSION) !== TRANSFORM_PROTOCOL_VERSION
) {
  throw new Error("LPM TS runtime helper protocol mismatch. Re-run `lpm exec` so LPM can refresh the runtime.");
}

const PACKAGE_TYPE_CACHE = new Map();
const DIR_ENTRIES_CACHE = new Map();
let tsState = null;
let sourceMapsEnabled = false;
let statIndexMap = null;
let dirtyStatEntries = new Map();
let statIndexExitRegistered = false;
let statIndexFlushTimer = null;

function ensureSourceMapsEnabled() {
  if (sourceMapsEnabled) {
    return;
  }
  sourceMapsEnabled = true;
  if (typeof process.setSourceMapsEnabled === "function") {
    try {
      process.setSourceMapsEnabled(true);
    } catch (_error) {
      // Best-effort source map activation for workspace TS stack traces.
    }
  }
}

function ensureTsState() {
  if (tsState !== null) {
    return tsState;
  }
  const { compilerOptions, baseUrlDir, pathsDir } = loadTsconfig(PROJECT_DIR);
  const pathsBaseDir = baseUrlDir || pathsDir;
  const tsconfigFingerprint = hashJson({ compilerOptions, pathsBaseDir });
  const compiledPaths = compileTsconfigPaths(compilerOptions.paths);
  const statContextFingerprint = hashJson({
    runtimeVersion: RUNTIME_VERSION,
    protocolVersion: TRANSFORM_PROTOCOL_VERSION,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    tsconfigFingerprint,
  });
  const statProjectId = hashJson({ projectDir: PROJECT_DIR }).slice(0, 12);
  const statContextId = statContextFingerprint.slice(0, 12);
  const statIndexProjectPrefix = `stat-index-v1-${statProjectId}-`;
  const statIndexFilename = `${statIndexProjectPrefix}${statContextId}.json`;
  const statIndexPath = path.join(CACHE_DIR, statIndexFilename);
  tsState = {
    compilerOptions,
    tsconfigFingerprint,
    baseUrlDir,
    pathsBaseDir,
    compiledPaths,
    statContextFingerprint,
    statIndexProjectPrefix,
    statIndexFilename,
    statIndexPath,
  };
  return tsState;
}

function isValidCacheKey(key) {
  return typeof key === "string" && CACHE_KEY_RE.test(key);
}

function sha256HexBuf(buf) {
  return cryptoMod().createHash("sha256").update(buf).digest("hex");
}

function isRealDir(dir) {
  try {
    const st = fs.lstatSync(dir);
    return st.isDirectory() && !st.isSymbolicLink();
  } catch (_error) {
    return false;
  }
}

function assertRealDir(dir) {
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error("cache directory is not a real directory");
  }
}

function ensurePrivateDir(dir) {
  if (dir === RAW_CACHE_DIR) {
    ensurePrivateDir(CACHE_DIR);
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertRealDir(dir);
}

function readRegularFileBuffer(filePath, maxBytes) {
  let fd = null;
  try {
    const flags =
      fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    fd = fs.openSync(filePath, flags);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) {
      return null;
    }
    if (process.platform === "win32") {
      const lst = fs.lstatSync(filePath);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        return null;
      }
    }
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, null);
      if (n <= 0) {
        return null;
      }
      offset += n;
    }
    return buf;
  } catch (_error) {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch (_closeError) {
        // Ignore close error on read-only cache descriptor.
      }
    }
  }
}

function readRegularFileUtf8(filePath, maxBytes) {
  const buf = readRegularFileBuffer(filePath, maxBytes);
  return buf === null ? null : buf.toString("utf8");
}

function writeFileAtomicPrivate(dir, targetPath, content) {
  ensurePrivateDir(dir);
  try {
    const existing = fs.lstatSync(targetPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      return false;
    }
  } catch (error) {
    if (!error || error.code !== "ENOENT") {
      return false;
    }
  }
  const nonce = cryptoMod().randomBytes(6).toString("hex");
  const tmp = `${targetPath}.${process.pid}.${nonce}.tmp`;
  try {
    fs.writeFileSync(tmp, content, { flag: "wx", mode: 0o600 });
    fs.renameSync(tmp, targetPath);
    return true;
  } catch (_error) {
    try {
      fs.unlinkSync(tmp);
    } catch (_unlinkError) {
      // Ignore best-effort temp cleanup error.
    }
    return false;
  }
}

function parseStatIndexFromDisk() {
  const result = new Map();
  if (!isRealDir(CACHE_DIR)) {
    return result;
  }
  const state = ensureTsState();
  const raw = readRegularFileUtf8(state.statIndexPath, STAT_INDEX_MAX_BYTES);
  if (raw === null) {
    return result;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (_error) {
    return result;
  }
  const maxAllowedWrittenAtMs = Date.now() + 1000;
  if (
    parsed &&
    parsed.schemaVersion === STAT_INDEX_SCHEMA_VERSION &&
    parsed.context === state.statContextFingerprint &&
    parsed.entries &&
    typeof parsed.entries === "object"
  ) {
    for (const [file, entry] of Object.entries(parsed.entries)) {
      if (result.size >= STAT_INDEX_MAX_ENTRIES) {
        break;
      }
      if (
        typeof file === "string" &&
        path.isAbsolute(file) &&
        entry &&
        typeof entry.size === "number" &&
        Number.isFinite(entry.size) &&
        entry.size >= 0 &&
        typeof entry.mtimeMs === "number" &&
        Number.isFinite(entry.mtimeMs) &&
        entry.mtimeMs >= 0 &&
        typeof entry.ctimeMs === "number" &&
        Number.isFinite(entry.ctimeMs) &&
        entry.ctimeMs >= 0 &&
        typeof entry.dev === "string" &&
        typeof entry.ino === "string" &&
        entry.ino !== "0" &&
        typeof entry.writtenAtMs === "number" &&
        Number.isFinite(entry.writtenAtMs) &&
        entry.writtenAtMs >= 0 &&
        entry.writtenAtMs <= maxAllowedWrittenAtMs &&
        (entry.format === "module" || entry.format === "commonjs") &&
        (entry.pkgType === "" || entry.pkgType === "module" || entry.pkgType === "commonjs") &&
        isValidCacheKey(entry.cacheKey)
      ) {
        result.set(file, {
          size: entry.size,
          mtimeMs: entry.mtimeMs,
          ctimeMs: entry.ctimeMs,
          dev: entry.dev,
          ino: entry.ino,
          pkgType: entry.pkgType,
          format: entry.format,
          cacheKey: entry.cacheKey,
          writtenAtMs: entry.writtenAtMs,
        });
      }
    }
  }
  return result;
}

function ensureStatIndexLoaded() {
  if (statIndexMap !== null) {
    return statIndexMap;
  }
  if (!STAT_CACHE_ENABLED) {
    statIndexMap = new Map();
    return statIndexMap;
  }
  statIndexMap = parseStatIndexFromDisk();
  if (!statIndexExitRegistered) {
    statIndexExitRegistered = true;
    process.once("beforeExit", saveStatIndex);
    process.once("exit", saveStatIndex);
  }
  return statIndexMap;
}

function scheduleStatIndexFlush() {
  if (!STAT_CACHE_ENABLED || statIndexFlushTimer !== null) {
    return;
  }
  statIndexFlushTimer = setTimeout(() => {
    statIndexFlushTimer = null;
    saveStatIndex();
  }, STAT_INDEX_FLUSH_DEBOUNCE_MS);
  if (typeof statIndexFlushTimer.unref === "function") {
    statIndexFlushTimer.unref();
  }
}

function cleanupStaleStatIndexFiles() {
  try {
    if (!isRealDir(CACHE_DIR)) {
      return;
    }
    const state = ensureTsState();
    for (const name of fs.readdirSync(CACHE_DIR)) {
      if (
        name !== state.statIndexFilename &&
        name.startsWith(state.statIndexProjectPrefix) &&
        name.endsWith(".json")
      ) {
        try {
          fs.unlinkSync(path.join(CACHE_DIR, name));
        } catch (_unlinkError) {
          // Ignore best-effort cleanup races.
        }
      }
    }
  } catch (_error) {
    // Ignore best-effort cleanup errors.
  }
}

function saveStatIndex() {
  if (statIndexFlushTimer !== null) {
    clearTimeout(statIndexFlushTimer);
    statIndexFlushTimer = null;
  }
  if (dirtyStatEntries.size === 0 || !STAT_CACHE_ENABLED) {
    return;
  }
  const pending = dirtyStatEntries;
  dirtyStatEntries = new Map();
  try {
    // Best-effort merge onto the latest verified on-disk snapshot.
    const merged = parseStatIndexFromDisk();
    for (const [file, entry] of pending.entries()) {
      merged.delete(file);
      merged.set(file, entry);
    }
    while (merged.size > STAT_INDEX_MAX_ENTRIES) {
      const oldestKey = merged.keys().next().value;
      merged.delete(oldestKey);
    }
    const state = ensureTsState();
    let payload = null;
    while (merged.size > 0) {
      const entries = Object.create(null);
      for (const [file, entry] of merged.entries()) {
        entries[file] = entry;
      }
      const candidate = JSON.stringify({
        schemaVersion: STAT_INDEX_SCHEMA_VERSION,
        context: state.statContextFingerprint,
        entries,
      });
      if (Buffer.byteLength(candidate, "utf8") <= STAT_INDEX_MAX_BYTES) {
        payload = candidate;
        break;
      }
      const dropCount = Math.max(1, Math.ceil(merged.size * 0.1));
      for (let i = 0; i < dropCount && merged.size > 0; i += 1) {
        merged.delete(merged.keys().next().value);
      }
    }
    if (payload !== null && writeFileAtomicPrivate(CACHE_DIR, state.statIndexPath, payload)) {
      cleanupStaleStatIndexFiles();
    }
    statIndexMap = merged;
  } catch (_error) {
    // Best-effort stat index persistence.
  }
}

function tryReadRawCache(key) {
  if (!isValidCacheKey(key) || !isRealDir(CACHE_DIR) || !isRealDir(RAW_CACHE_DIR)) {
    return null;
  }
  const rawPath = path.join(RAW_CACHE_DIR, `${key}.js`);
  const buf = readRegularFileBuffer(rawPath, MAX_TRANSFORM_OUTPUT_BYTES + 1024);
  if (buf === null) {
    return null;
  }
  const trailerIdx = buf.lastIndexOf(RAW_CACHE_TRAILER_PREFIX_BUF);
  if (trailerIdx === -1) {
    return null;
  }
  const metaJson = buf
    .toString("utf8", trailerIdx + RAW_CACHE_TRAILER_PREFIX_BUF.length)
    .trim();
  let meta;
  try {
    meta = JSON.parse(metaJson);
  } catch (_error) {
    return null;
  }
  if (
    !meta ||
    meta.v !== RAW_CACHE_META_VERSION ||
    meta.key !== key ||
    meta.runtimeVersion !== RUNTIME_VERSION ||
    meta.protocolVersion !== TRANSFORM_PROTOCOL_VERSION ||
    meta.len !== trailerIdx ||
    typeof meta.sha256 !== "string"
  ) {
    return null;
  }
  const codeSlice = buf.subarray(0, trailerIdx);
  if (sha256HexBuf(codeSlice) !== meta.sha256) {
    return null;
  }
  return codeSlice.toString("utf8");
}

function writeRawCache(key, code) {
  if (!isValidCacheKey(key)) {
    return false;
  }
  const codeBuf = Buffer.from(code, "utf8");
  const meta = JSON.stringify({
    v: RAW_CACHE_META_VERSION,
    key,
    runtimeVersion: RUNTIME_VERSION,
    protocolVersion: TRANSFORM_PROTOCOL_VERSION,
    len: codeBuf.length,
    sha256: sha256HexBuf(codeBuf),
  });
  const trailerBuf = Buffer.from(`${RAW_CACHE_TRAILER_PREFIX}${meta}\n`, "utf8");
  const payload = Buffer.concat([codeBuf, trailerBuf]);
  const rawPath = path.join(RAW_CACHE_DIR, `${key}.js`);
  try {
    if (writeFileAtomicPrivate(RAW_CACHE_DIR, rawPath, payload)) {
      return true;
    }
    // Retry once in case a concurrent cache clean removed RAW_CACHE_DIR.
    return writeFileAtomicPrivate(RAW_CACHE_DIR, rawPath, payload);
  } catch (_error) {
    return false;
  }
}

function compileTsconfigPaths(paths) {
  if (!paths || typeof paths !== "object") {
    return [];
  }
  const entries = [];
  for (const [pattern, rawTargets] of Object.entries(paths)) {
    const star = pattern.indexOf("*");
    const targets = [];
    const targetList = Array.isArray(rawTargets) ? rawTargets : [rawTargets];
    for (const target of targetList) {
      if (typeof target !== "string") continue;
      const targetStar = target.indexOf("*");
      if (targetStar !== -1 && target.indexOf("*", targetStar + 1) !== -1) continue;
      targets.push({ target, star: targetStar });
    }
    if (targets.length === 0) continue;
    entries.push({
      pattern,
      star,
      prefix: star === -1 ? pattern : pattern.slice(0, star),
      suffix: star === -1 ? "" : pattern.slice(star + 1),
      targets,
    });
  }
  return entries;
}

moduleApi.registerHooks({
  resolve(specifier, context, nextResolve) {
    const parentURL = context.parentURL;
    if (WORKSPACE_ROOT) {
      try {
        return nextResolve(specifier, context);
      } catch (err) {
        const fallbackUrl = resolveWorkspaceTsFallback(specifier, parentURL);
        if (fallbackUrl) {
          return { url: fallbackUrl, shortCircuit: true };
        }
        throw err;
      }
    }
    const isNodeModulesParent = Boolean(
      parentURL &&
        (parentURL.includes("/node_modules/") || parentURL.includes("%5Cnode_modules%5C"))
    );
    if (
      isNodeModulesParent &&
      (!TS_URL_EXT_RE.test(parentURL) ||
        !(specifier.startsWith(".") || specifier.startsWith("file:") || path.isAbsolute(specifier)))
    ) {
      if (TRACE_ENABLED) {
        traceEvent("resolve", process.hrtime.bigint(), {
          specifier,
          parentURL,
          result: "next",
        });
      }
      return nextResolve(specifier, context);
    }
    const traceStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
    const mapped = resolveSpecifier(specifier, parentURL);
    if (TRACE_ENABLED) {
      traceEvent("resolve", traceStart, {
        specifier,
        parentURL: context.parentURL || "",
        result: mapped ? mapped.fileUrl || mapped : "next",
      });
    }
    if (mapped) {
      return { url: mapped.fileUrl || pathToFileURL(mapped).href, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (!url.startsWith("file:")) {
      return nextLoad(url, context);
    }

    const filename = fileURLToPath(url);
    if (!TS_EXT_RE.test(filename)) {
      return nextLoad(url, context);
    }
    if (!isInsideWorkspaceSource(filename)) {
      return nextLoad(url, context);
    }
    ensureSourceMapsEnabled();

    const loadStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
    const observedAtMs = Date.now();
    const st = STAT_CACHE_ENABLED ? statBigIntNoThrow(filename) : undefined;
    const stSize = st ? Number(st.size) : -1;
    const stMtimeMs = st ? Number(st.mtimeNs) / 1e6 : -1;
    const stCtimeMs = st ? Number(st.ctimeNs) / 1e6 : -1;
    const stDev = st ? st.dev.toString() : "";
    const stIno = st ? st.ino.toString() : "0";
    const pkgType =
      filename.endsWith(".mts") || filename.endsWith(".cts")
        ? ""
        : nearestPackageType(filename);

    if (st && st.isFile() && st.ino !== 0n) {
      const index = ensureStatIndexLoaded();
      const entry = index.get(filename);
      if (
        entry &&
        entry.size === stSize &&
        entry.mtimeMs === stMtimeMs &&
        entry.ctimeMs === stCtimeMs &&
        entry.dev === stDev &&
        entry.ino === stIno &&
        entry.pkgType === pkgType &&
        Math.max(stMtimeMs, stCtimeMs) < entry.writtenAtMs - RACILY_CLEAN_GUARD_MS
      ) {
        const cacheLookupStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
        const rawCached = tryReadRawCache(entry.cacheKey);
        if (TRACE_ENABLED) {
          traceEvent("cache_lookup", cacheLookupStart, {
            filename,
            cachePath: path.join(RAW_CACHE_DIR, `${entry.cacheKey}.js`),
            hit: rawCached !== null,
          });
        }
        if (rawCached !== null) {
          if (TRACE_ENABLED) {
            traceEvent("load_hook", loadStart, { filename, format: entry.format });
          }
          return {
            format: entry.format,
            source: rawCached,
            shortCircuit: true,
          };
        }
      }
    }

    const readStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
    const source = fs.readFileSync(filename, "utf8");
    if (TRACE_ENABLED) {
      traceEvent("source_read", readStart, { filename, bytes: Buffer.byteLength(source) });
    }
    const formatStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
    const format = moduleFormat(filename, source);
    if (TRACE_ENABLED) {
      traceEvent("module_format", formatStart, { filename, format });
    }
    const { code: transformedSource, key } = loadTransformedSource(filename, source, format);
    if (st && st.isFile() && st.ino !== 0n && STAT_CACHE_ENABLED) {
      const postSt = statBigIntNoThrow(filename);
      if (
        postSt &&
        postSt.size === st.size &&
        postSt.mtimeNs === st.mtimeNs &&
        postSt.ctimeNs === st.ctimeNs &&
        postSt.dev === st.dev &&
        postSt.ino === st.ino
      ) {
        const index = ensureStatIndexLoaded();
        const record = {
          size: stSize,
          mtimeMs: stMtimeMs,
          ctimeMs: stCtimeMs,
          dev: stDev,
          ino: stIno,
          pkgType,
          format,
          cacheKey: key,
          writtenAtMs: observedAtMs,
        };
        index.set(filename, record);
        dirtyStatEntries.set(filename, record);
        scheduleStatIndexFlush();
      }
    }
    if (TRACE_ENABLED) {
      traceEvent("load_hook", loadStart, { filename, format });
    }
    return {
      format,
      source: transformedSource,
      shortCircuit: true,
    };
  },
});

function loadTransformedSource(filename, source, format) {
  const options = transformOptionsFor(format);
  const cacheKeyStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  const key = cacheKey(filename, source, format, options);
  if (TRACE_ENABLED) {
    traceEvent("cache_key", cacheKeyStart, { filename, format, key });
  }
  const rawCachePath = path.join(RAW_CACHE_DIR, `${key}.js`);
  const cacheLookupStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  const cached = tryReadRawCache(key);
  if (TRACE_ENABLED) {
    traceEvent("cache_lookup", cacheLookupStart, {
      filename,
      cachePath: rawCachePath,
      hit: cached !== null,
    });
  }
  if (cached !== null) {
    return { code: cached, key };
  }

  const transformStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  const transformed = transformSource(filename, source, format, options);
  if (TRACE_ENABLED) {
    traceEvent("transform_roundtrip", transformStart, {
      filename,
      format,
      bytesIn: Buffer.byteLength(source),
      bytesOut: Buffer.byteLength(transformed),
    });
  }
  const cacheWriteStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  writeRawCache(key, transformed);
  if (TRACE_ENABLED) {
    traceEvent("cache_write", cacheWriteStart, {
      filename,
      cachePath: rawCachePath,
      bytes: Buffer.byteLength(transformed),
    });
  }
  return { code: transformed, key };
}

function transformSource(filename, source, format, options) {
  const request = {
    schemaVersion: TRANSFORM_PROTOCOL_VERSION,
    filename,
    source,
    format,
    sourceMap: true,
    options,
  };

  if (!persistentTransformUnavailable) {
    try {
      const persistentResult = transformSourceWithPersistentHelper(request, filename);
      if (persistentResult !== null) {
        return persistentResult;
      }
    } catch (error) {
      if (!error || !error.lpmPersistentTransport) {
        throw error;
      }
      persistentTransformUnavailable = true;
      shutdownPersistentTransformClient();
    }
  }

  return transformSourceOnce(request, filename);
}

function transformSourceOnce(request, filename) {
  const result = childProcess().spawnSync(TRANSFORMER, ["internal-ts-transform"], {
    input: JSON.stringify(request),
    encoding: "utf8",
    maxBuffer: MAX_TRANSFORM_OUTPUT_BYTES,
    windowsHide: true,
  });

  if (result.error) {
    throw new Error(`LPM OXC TypeScript transform failed to start: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const stderr = String(result.stderr || "").trim();
    const stdout = String(result.stdout || "").trim();
    const detail = stderr || stdout || `exit status ${result.status}`;
    throw new Error(`LPM OXC TypeScript transform failed for ${filename}:\n${detail}`);
  }

  let response;
  try {
    response = JSON.parse(result.stdout);
  } catch (error) {
    throw new Error(`LPM OXC TypeScript transform returned invalid JSON for ${filename}: ${error.message}`);
  }
  if (
    !response ||
    response.schemaVersion !== TRANSFORM_PROTOCOL_VERSION ||
    typeof response.code !== "string"
  ) {
    throw new Error(`LPM OXC TypeScript transform returned an invalid response for ${filename}`);
  }
  return response.code;
}

function transformSourceWithPersistentHelper(request, filename) {
  const client = ensurePersistentTransformClient();
  if (!client) {
    return null;
  }

  const requestId = ++client.nextRequestId;
  const requestPath = path.join(client.sessionDir, `request-${requestId}.json`);
  const responsePath = path.join(client.sessionDir, `response-${requestId}.json`);
  const requestTmpPath = `${requestPath}.${process.pid}.tmp`;
  const requestJson = JSON.stringify(request);
  const requestPayload = Buffer.from(requestJson);
  const requestMode = requestPayload.length <= client.requestBuffer.byteLength ? MODE_INLINE : MODE_FILE;
  let resetToIdle = false;
  const transportStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  let responseMode = MODE_NONE;
  let responseBytes = 0;

  try {
    if (Atomics.load(client.control, CONTROL_STATE) !== STATE_IDLE) {
      throw persistentTransportError("LPM TS runtime persistent helper is not idle");
    }

    Atomics.store(client.control, CONTROL_RESPONSE_MODE, MODE_NONE);
    Atomics.store(client.control, CONTROL_RESPONSE_BYTES, 0);
    if (requestMode === MODE_INLINE) {
      client.requestBytes.set(requestPayload);
    } else {
      fs.writeFileSync(requestTmpPath, requestJson, { encoding: "utf8", mode: 0o600 });
      fs.renameSync(requestTmpPath, requestPath);
    }

    Atomics.store(client.control, CONTROL_REQUEST_ID, requestId);
    Atomics.store(client.control, CONTROL_REQUEST_MODE, requestMode);
    Atomics.store(client.control, CONTROL_REQUEST_BYTES, requestPayload.length);
    Atomics.store(client.control, CONTROL_STATE, STATE_REQUEST);
    Atomics.notify(client.control, CONTROL_STATE, 1);

    waitForPersistentResponse(client, filename);
    resetToIdle = true;

    responseMode = Atomics.load(client.control, CONTROL_RESPONSE_MODE);
    responseBytes = Atomics.load(client.control, CONTROL_RESPONSE_BYTES);
    let response;
    try {
      response = JSON.parse(readPersistentResponse(client, responsePath, responseMode, responseBytes));
    } catch (error) {
      throw persistentTransportError(`LPM OXC TypeScript transform returned invalid JSON for ${filename}: ${error.message}`);
    }

    if (!response || response.schemaVersion !== TRANSFORM_PROTOCOL_VERSION) {
      throw persistentTransportError(`LPM OXC TypeScript transform returned an invalid response for ${filename}`);
    }
    if (response.transportError && typeof response.error === "string") {
      throw persistentTransportError(`LPM OXC TypeScript persistent helper failed for ${filename}:\n${response.error}`);
    }
    if (typeof response.error === "string") {
      throw new Error(`LPM OXC TypeScript transform failed for ${filename}:\n${response.error}`);
    }
    if (typeof response.code !== "string") {
      throw persistentTransportError(`LPM OXC TypeScript transform returned an invalid response for ${filename}`);
    }
    if (TRACE_ENABLED) {
      traceEvent("persistent_transport", transportStart, {
        filename,
        requestMode: modeName(requestMode),
        responseMode: modeName(responseMode),
        requestBytes: requestPayload.length,
        responseBytes,
      });
    }
    return response.code;
  } finally {
    try {
      if (requestMode === MODE_FILE) {
        fs.rmSync(requestTmpPath, { force: true });
        fs.rmSync(requestPath, { force: true });
      }
      if (responseMode === MODE_FILE) {
        fs.rmSync(responsePath, { force: true });
      }
    } catch (_error) {
      // Best-effort cleanup for short-lived IPC files.
    }
    if (resetToIdle) {
      Atomics.store(client.control, CONTROL_STATE, STATE_IDLE);
      Atomics.notify(client.control, CONTROL_STATE, 1);
    }
  }
}

function readPersistentResponse(client, responsePath, responseMode, responseBytes) {
  if (responseMode === MODE_INLINE) {
    return Buffer.from(client.responseBuffer, 0, responseBytes).toString("utf8");
  }
  if (responseMode === MODE_FILE) {
    return fs.readFileSync(responsePath, "utf8");
  }
  throw persistentTransportError("LPM OXC TypeScript persistent helper did not publish a response");
}

function ensurePersistentTransformClient() {
  if (persistentTransformUnavailable || process.env.LPM_TS_RUNTIME_PERSISTENT_TRANSFORM === "0") {
    return null;
  }
  if (persistentTransformClient) {
    return persistentTransformClient;
  }
  if (
    typeof workerThreads().Worker !== "function" ||
    typeof SharedArrayBuffer !== "function" ||
    typeof Atomics.wait !== "function" ||
    !fs.existsSync(WORKER_PATH)
  ) {
    persistentTransformUnavailable = true;
    return null;
  }

  const sessionRoot = path.join(CACHE_DIR, "sessions");
  const sessionDir = path.join(
    sessionRoot,
    `${process.pid}-${Date.now()}-${cryptoMod().randomBytes(4).toString("hex")}`
  );
  try {
    ensurePrivateDir(CACHE_DIR);
    ensurePrivateDir(sessionRoot);
    fs.mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
    assertRealDir(sessionDir);
  } catch (_error) {
    persistentTransformUnavailable = true;
    return null;
  }

  const sharedBuffer = new SharedArrayBuffer(7 * Int32Array.BYTES_PER_ELEMENT);
  const requestBuffer = new SharedArrayBuffer(INLINE_REQUEST_BUFFER_BYTES);
  const responseBuffer = new SharedArrayBuffer(INLINE_RESPONSE_BUFFER_BYTES);
  const control = new Int32Array(sharedBuffer);
  const client = {
    control,
    nextRequestId: 0,
    requestBuffer,
    requestBytes: new Uint8Array(requestBuffer),
    responseBuffer,
    responseBytes: new Uint8Array(responseBuffer),
    sessionDir,
    worker: null,
  };

  try {
    client.worker = new (workerThreads().Worker)(WORKER_PATH, {
      execArgv: [],
      env: persistentWorkerEnv(),
      workerData: {
        sessionDir,
        sharedBuffer,
        requestBuffer,
        responseBuffer,
        transformer: TRANSFORMER,
        protocolVersion: TRANSFORM_PROTOCOL_VERSION,
        maxTransformOutputBytes: MAX_TRANSFORM_OUTPUT_BYTES,
      },
    });
  } catch (_error) {
    persistentTransformUnavailable = true;
    cleanupPersistentSession(sessionDir);
    return null;
  }

  client.worker.unref();
  client.worker.on("error", () => {
    persistentTransformUnavailable = true;
  });
  client.worker.on("exit", (code) => {
    if (code !== 0) {
      persistentTransformUnavailable = true;
    }
  });
  process.once("exit", shutdownPersistentTransformClient);
  persistentTransformClient = client;
  return client;
}

function persistentWorkerEnv() {
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  return env;
}

function modeName(mode) {
  if (mode === MODE_INLINE) {
    return "inline";
  }
  if (mode === MODE_FILE) {
    return "file";
  }
  return "none";
}

function waitForPersistentResponse(client, filename) {
  const deadline = Date.now() + PERSISTENT_TRANSFORM_TIMEOUT_MS;
  while (Atomics.load(client.control, CONTROL_STATE) === STATE_REQUEST) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      Atomics.store(client.control, CONTROL_SHUTDOWN, 1);
      Atomics.notify(client.control, CONTROL_STATE, 1);
      throw persistentTransportError(`LPM OXC TypeScript persistent helper timed out for ${filename}`);
    }
    Atomics.wait(client.control, CONTROL_STATE, STATE_REQUEST, Math.min(remaining, 1000));
  }

  if (Atomics.load(client.control, CONTROL_STATE) !== STATE_RESPONSE) {
    throw persistentTransportError(`LPM OXC TypeScript persistent helper stopped before transforming ${filename}`);
  }
}

function persistentTransportError(message) {
  const error = new Error(message);
  error.lpmPersistentTransport = true;
  return error;
}

function shutdownPersistentTransformClient() {
  const client = persistentTransformClient;
  if (!client) {
    return;
  }
  persistentTransformClient = null;
  Atomics.store(client.control, CONTROL_SHUTDOWN, 1);
  Atomics.notify(client.control, CONTROL_STATE, 1);
  try {
    client.worker.terminate();
  } catch (_error) {
    persistentTransformUnavailable = true;
  }
  cleanupPersistentSession(client.sessionDir);
}

function cleanupPersistentSession(sessionDir) {
  try {
    if (!isRealDir(CACHE_DIR) || !isRealDir(path.dirname(sessionDir)) || !isRealDir(sessionDir)) {
      return;
    }
    fs.rmSync(sessionDir, { recursive: true, force: true });
  } catch (_error) {
    persistentTransformUnavailable = true;
  }
}

function transformOptionsFor(format) {
  const { compilerOptions } = ensureTsState();
  const jsx = {
    runtime: "automatic",
    development: compilerOptions.jsx === "react-jsxdev",
  };
  if (compilerOptions.jsx === "react" || compilerOptions.jsxFactory || compilerOptions.jsxFragmentFactory) {
    jsx.runtime = "classic";
  }
  if (typeof compilerOptions.jsxImportSource === "string") {
    jsx.importSource = compilerOptions.jsxImportSource;
  }
  if (typeof compilerOptions.jsxFactory === "string") {
    jsx.pragma = compilerOptions.jsxFactory;
  }
  if (typeof compilerOptions.jsxFragmentFactory === "string") {
    jsx.pragmaFrag = compilerOptions.jsxFragmentFactory;
  }
  return {
    format,
    jsx,
  };
}

function cacheKey(filename, source, format, options) {
  const { tsconfigFingerprint } = ensureTsState();
  return hashJson({
    runtimeVersion: RUNTIME_VERSION,
    protocolVersion: TRANSFORM_PROTOCOL_VERSION,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    filename,
    tsconfigFingerprint,
    format,
    options,
    sourceHash: hashString(source),
  });
}

function hashString(value) {
  return cryptoMod().createHash("sha256").update(value).digest("hex");
}

function hashJson(value) {
  return hashString(JSON.stringify(value || {}));
}

function loadTsconfig(projectDir) {
  const tsconfigPath = path.join(projectDir, "tsconfig.json");
  const traceStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
  const config = readTsconfig(tsconfigPath, []);
  if (TRACE_ENABLED) {
    traceEvent("tsconfig_load", traceStart, { tsconfigPath, found: !config.missing });
  }
  // `${configDir}` is the directory of the config being used, whichever file
  // of its `extends` chain says it.
  const { compilerOptions } = config;
  if (compilerOptions.paths && typeof compilerOptions.paths === "object") {
    compilerOptions.paths = Object.fromEntries(
      Object.entries(compilerOptions.paths).map(([pattern, targets]) => [
        pattern,
        Array.isArray(targets)
          ? targets.map((target) => expandConfigDir(target, projectDir))
          : targets,
      ]),
    );
  }
  return config;
}

function expandConfigDir(value, projectDir) {
  return typeof value === "string" && value.startsWith("${configDir}")
    ? path.join(projectDir, value.slice("${configDir}".length))
    : value;
}

/// A config with the ones it extends merged as tsc merges them: a later one
/// wins, each option is replaced whole, and a relative `baseUrl` or `paths`
/// belongs to the file that sets it.
function readTsconfig(file, chain, known = new Map()) {
  if (known.has(file)) {
    return known.get(file);
  }
  const merged = { compilerOptions: {}, baseUrlDir: null, pathsDir: path.dirname(file) };
  known.set(file, merged);
  let parsed;
  try {
    parsed = JSON.parse(normalizeJsonc(fs.readFileSync(file, "utf8")));
  } catch (error) {
    if (error.code === "ENOENT" && chain.length === 0) {
      merged.missing = true;
    } else {
      warnAboutTsconfig(`could not read ${displayPath(file)}: ${error.message}`);
    }
    return merged;
  }
  if (!parsed || typeof parsed !== "object") {
    return merged;
  }
  const directory = path.dirname(file);
  const bases = Array.isArray(parsed.extends) ? parsed.extends : [parsed.extends];
  for (const base of bases) {
    if (typeof base !== "string" || base === "") {
      continue;
    }
    const baseFile = resolveExtendedTsconfig(base, directory);
    if (baseFile === null) {
      warnAboutTsconfig(`${displayPath(file)} extends ${JSON.stringify(base)}, which was not found`);
      continue;
    }
    if (baseFile === file || chain.includes(baseFile)) {
      continue;
    }
    const inherited = readTsconfig(baseFile, [...chain, file], known);
    Object.assign(merged.compilerOptions, inherited.compilerOptions);
    merged.baseUrlDir = inherited.baseUrlDir ?? merged.baseUrlDir;
    if (inherited.compilerOptions.paths) {
      merged.pathsDir = inherited.pathsDir;
    }
  }
  const own = parsed.compilerOptions;
  if (own && typeof own === "object") {
    Object.assign(merged.compilerOptions, own);
    if (typeof own.baseUrl === "string" && own.baseUrl.length > 0) {
      merged.baseUrlDir = path.resolve(directory, expandConfigDir(own.baseUrl, PROJECT_DIR));
    }
    if (own.paths) {
      merged.pathsDir = directory;
    }
  }
  return merged;
}

function resolveExtendedTsconfig(base, directory) {
  const isFile = (file) => {
    try {
      return fs.statSync(file).isFile();
    } catch (_error) {
      return false;
    }
  };
  if (/^\.{1,2}(?:[/\\]|$)/.test(base) || path.isAbsolute(base)) {
    const file = path.resolve(directory, base);
    return [file, `${file}.json`].find(isFile) ?? null;
  }
  const packageRequire = moduleApi.createRequire(path.join(directory, "tsconfig.json"));
  const resolveFile = (specifier) => {
    try {
      const file = packageRequire.resolve(specifier);
      return file.endsWith(".json") && isFile(file) ? file : null;
    } catch (_error) {
      return null;
    }
  };
  // A package named without a file offers its `tsconfig` or its tsconfig.json.
  // Its `main` is what `require` loads, which only `exports` shares.
  const root = /^(?:@[^/]+\/)?[^/]+$/.test(base)
    ? (packageRequire.resolve.paths(base) ?? [])
        .map((modules) => path.join(modules, base))
        .find((candidate) => isFile(path.join(candidate, "package.json")))
    : undefined;
  if (root !== undefined) {
    let manifest = {};
    try {
      manifest = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")) ?? {};
    } catch (_error) {
      // Its tsconfig.json is still tried.
    }
    const named =
      typeof manifest.tsconfig === "string" ? path.resolve(root, manifest.tsconfig) : null;
    const candidates = named === null ? [] : [named, `${named}.json`];
    const offered = [...candidates, path.join(root, "tsconfig.json")].find(isFile);
    return offered ?? (manifest.exports === undefined ? null : resolveFile(base));
  }
  return resolveFile(base) ?? resolveFile(`${base}.json`) ?? resolveFile(`${base}/tsconfig.json`);
}

function displayPath(file) {
  const relative = path.relative(PROJECT_DIR, file);
  return relative.startsWith("..") ? file : relative;
}

/// Says a problem once for a command: Node processes the script starts load
/// this runtime too.
function warnAboutTsconfig(message) {
  if (process.env.LPM_TS_RUNTIME_TSCONFIG_WARNED === "1") {
    return;
  }
  process.env.LPM_TS_RUNTIME_TSCONFIG_WARNED = "1";
  process.stderr.write(`lpm: ${message}\n`);
}

function normalizeJsonc(text) {
  const chars = Array.from(text.replace(/^\uFEFF/, ""));
  let quoted = false;
  for (let i = 0; i < chars.length; i += 1) {
    if (quoted) {
      if (chars[i] === "\\") i += 1;
      else if (chars[i] === '"') quoted = false;
    } else if (chars[i] === '"') {
      quoted = true;
    } else if (chars[i] === "/" && chars[i + 1] === "/") {
      while (i < chars.length && chars[i] !== "\n" && chars[i] !== "\r") {
        chars[i++] = " ";
      }
    } else if (chars[i] === "/" && chars[i + 1] === "*") {
      chars[i++] = " ";
      chars[i++] = " ";
      while (i < chars.length && !(chars[i] === "*" && chars[i + 1] === "/")) {
        if (chars[i] !== "\n" && chars[i] !== "\r") chars[i] = " ";
        i += 1;
      }
      if (i === chars.length) throw new SyntaxError("Unterminated JSON comment");
      chars[i++] = " ";
      chars[i] = " ";
    }
  }
  quoted = false;
  for (let i = 0; i < chars.length; i += 1) {
    if (quoted) {
      if (chars[i] === "\\") i += 1;
      else if (chars[i] === '"') quoted = false;
    } else if (chars[i] === '"') {
      quoted = true;
    } else if (chars[i] === ",") {
      let next = i + 1;
      while (next < chars.length && /\s/.test(chars[next])) next += 1;
      if (chars[next] === "}" || chars[next] === "]") chars[i] = " ";
    }
  }
  return chars.join("");
}

function moduleFormat(filename, source) {
  if (filename.endsWith(".mts")) {
    return "module";
  }
  if (filename.endsWith(".cts")) {
    return "commonjs";
  }
  const packageType = nearestPackageType(filename);
  if (packageType === "module") {
    return "module";
  }
  return hasEsmSyntax(source) ? "module" : "commonjs";
}

function nearestPackageType(filename) {
  const startDir = path.dirname(filename);
  const cached = PACKAGE_TYPE_CACHE.get(startDir);
  if (cached !== undefined) {
    return cached;
  }
  const visited = [];
  let current = startDir;
  let result = "commonjs";
  while (true) {
    const hit = PACKAGE_TYPE_CACHE.get(current);
    if (hit !== undefined) {
      result = hit;
      break;
    }
    visited.push(current);
    const packageJson = path.join(current, "package.json");
    try {
      const parsed = JSON.parse(fs.readFileSync(packageJson, "utf8"));
      result = parsed && parsed.type === "module" ? "module" : "commonjs";
      break;
    } catch (_error) {
      const parent = path.dirname(current);
      if (parent === current) {
        break;
      }
      current = parent;
    }
  }
  for (const dir of visited) {
    PACKAGE_TYPE_CACHE.set(dir, result);
  }
  return result;
}

const ESM_KEYWORD_HINT_RE = /\b(?:import|export|await)\b/;

function hasEsmSyntax(source) {
  if (!ESM_KEYWORD_HINT_RE.test(source)) {
    return false;
  }
  const masked = sourceSyntaxMask(source);
  return (
    hasImportMetaSyntax(masked) ||
    hasTopLevelAwaitSyntax(masked) ||
    hasRuntimeImportSyntax(masked) ||
    hasRuntimeExportSyntax(masked)
  );
}

function hasImportMetaSyntax(source) {
  let index = 0;
  while ((index = findWord(source, "import", index)) !== -1) {
    let cursor = skipWhitespace(source, index + "import".length);
    if (source[cursor] === ".") {
      cursor = skipWhitespace(source, cursor + 1);
      if (startsWordAt(source, cursor, "meta")) {
        return true;
      }
    }
    index += "import".length;
  }
  return false;
}

function hasTopLevelAwaitSyntax(source) {
  let curlyDepth = 0;
  for (let index = 0; index < source.length; index += 1) {
    const ch = source[index];
    if (ch === "{") {
      curlyDepth += 1;
      continue;
    }
    if (ch === "}") {
      curlyDepth = Math.max(0, curlyDepth - 1);
      continue;
    }
    if (curlyDepth === 0 && startsWordAt(source, index, "await")) {
      return true;
    }
  }
  return false;
}

function hasRuntimeImportSyntax(source) {
  let index = 0;
  while ((index = findWord(source, "import", index)) !== -1) {
    let cursor = skipWhitespace(source, index + "import".length);
    const ch = source[cursor];
    if (ch === "(" || ch === ".") {
      index += "import".length;
      continue;
    }
    if (startsWordAt(source, cursor, "type")) {
      index += "import".length;
      continue;
    }
    const importEquals = readIdentifier(source, cursor);
    if (importEquals) {
      const afterIdentifier = skipWhitespace(source, importEquals.end);
      if (source[afterIdentifier] === "=") {
        index += "import".length;
        continue;
      }
    }
    if (ch === "{") {
      const end = matchingBraceEnd(source, cursor);
      if (end !== -1 && allTypeSpecifiers(source.slice(cursor + 1, end))) {
        index = end + 1;
        continue;
      }
    }
    return true;
  }
  return false;
}

function hasRuntimeExportSyntax(source) {
  let index = 0;
  while ((index = findWord(source, "export", index)) !== -1) {
    let cursor = skipWhitespace(source, index + "export".length);
    if (
      startsWordAt(source, cursor, "type") ||
      startsWordAt(source, cursor, "interface") ||
      startsWordAt(source, cursor, "declare")
    ) {
      index += "export".length;
      continue;
    }
    if (source[cursor] === "=") {
      index += "export".length;
      continue;
    }
    if (source[cursor] === "{") {
      const end = matchingBraceEnd(source, cursor);
      if (end !== -1 && allTypeSpecifiers(source.slice(cursor + 1, end))) {
        index = end + 1;
        continue;
      }
    }
    return true;
  }
  return false;
}

function findWord(source, word, start) {
  let index = start;
  while ((index = source.indexOf(word, index)) !== -1) {
    if (startsWordAt(source, index, word)) {
      return index;
    }
    index += word.length;
  }
  return -1;
}

function startsWordAt(source, index, word) {
  return (
    source.startsWith(word, index) &&
    !isIdentifierChar(source[index - 1] || "") &&
    !isIdentifierChar(source[index + word.length] || "")
  );
}

function readIdentifier(source, index) {
  if (!/[A-Za-z_$]/.test(source[index] || "")) {
    return null;
  }
  let end = index + 1;
  while (/[A-Za-z0-9_$]/.test(source[end] || "")) {
    end += 1;
  }
  return { value: source.slice(index, end), end };
}

function skipWhitespace(source, index) {
  let cursor = index;
  while (cursor < source.length && /\s/.test(source[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function matchingBraceEnd(source, start) {
  let depth = 0;
  for (let index = start; index < source.length; index += 1) {
    if (source[index] === "{") {
      depth += 1;
    } else if (source[index] === "}") {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

function allTypeSpecifiers(specifiers) {
  const parts = specifiers
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  return parts.length > 0 && parts.every((part) => part === "type" || part.startsWith("type "));
}

function sourceSyntaxMask(source) {
  const parts = [];
  let copyStart = 0;
  let index = 0;
  const len = source.length;
  let regexAllowed = true;
  const flush = (end) => {
    if (end > copyStart) {
      let cursor = end - 1;
      while (cursor >= copyStart && /\s/.test(source[cursor])) {
        cursor -= 1;
      }
      if (cursor >= copyStart) {
        const last = source[cursor];
        if ("({[=,:;?!&|+-*%^~<>".includes(last)) {
          regexAllowed = true;
        } else if (/[A-Za-z0-9_$]/.test(last)) {
          let start = cursor;
          while (start > copyStart && /[A-Za-z0-9_$]/.test(source[start - 1])) {
            start -= 1;
          }
          regexAllowed = REGEX_PREFIX_KEYWORDS.has(source.slice(start, cursor + 1));
        } else {
          regexAllowed = false;
        }
      }
      parts.push(source.slice(copyStart, end));
    }
  };
  while (index < len) {
    const ch = source[index];
    const next = source[index + 1];
    if (ch === "/" && next === "/") {
      flush(index);
      const start = index;
      index += 2;
      while (index < len && source[index] !== "\n" && source[index] !== "\r") {
        index += 1;
      }
      parts.push(" ".repeat(index - start));
      copyStart = index;
      continue;
    }
    if (ch === "/" && next === "*") {
      flush(index);
      const start = index;
      index += 2;
      while (index < len) {
        if (source[index] === "*" && source[index + 1] === "/") {
          index += 2;
          break;
        }
        index += 1;
      }
      parts.push(maskSourceSegment(source, start, index));
      copyStart = index;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      const quote = ch;
      flush(index);
      const start = index;
      index += 1;
      while (index < len) {
        const current = source[index];
        index += 1;
        if (current === "\\") {
          if (index < len) {
            index += 1;
          }
          continue;
        }
        if (current === quote) {
          break;
        }
      }
      parts.push(maskSourceSegment(source, start, index));
      copyStart = index;
      continue;
    }
    if (ch === "/" && next !== ">" && source[index - 1] !== "<") {
      flush(index);
      copyStart = index;
      if (regexAllowed) {
        const regexEnd = regexLiteralEnd(source, index);
        if (regexEnd !== -1) {
          parts.push(maskSourceSegment(source, index, regexEnd));
          index = regexEnd;
          copyStart = index;
          continue;
        }
      }
    }
    index += 1;
  }
  flush(len);
  return parts.length === 1 ? parts[0] : parts.join("");
}

const REGEX_PREFIX_KEYWORDS = new Set([
  "await",
  "case",
  "delete",
  "do",
  "else",
  "in",
  "instanceof",
  "of",
  "return",
  "throw",
  "typeof",
  "void",
  "yield",
]);

function regexLiteralEnd(source, start) {
  let cursor = start + 1;
  let inClass = false;
  while (cursor < source.length) {
    const ch = source[cursor];
    if (ch === "\n" || ch === "\r") {
      return -1;
    }
    if (ch === "\\") {
      cursor += 2;
      continue;
    }
    if (ch === "[") {
      inClass = true;
      cursor += 1;
      continue;
    }
    if (ch === "]" && inClass) {
      inClass = false;
      cursor += 1;
      continue;
    }
    if (ch === "/" && !inClass) {
      cursor += 1;
      while (cursor < source.length && /[A-Za-z]/.test(source[cursor])) {
        cursor += 1;
      }
      return cursor;
    }
    cursor += 1;
  }
  return -1;
}

function maskSourceSegment(source, start, end) {
  let out = "";
  for (let cursor = start; cursor < end; cursor += 1) {
    const ch = source[cursor];
    out += ch === "\n" || ch === "\r" ? ch : " ";
  }
  return out;
}

function isIdentifierChar(ch) {
  return /[A-Za-z0-9_$]/.test(ch);
}

function resolveSpecifier(specifier, parentURL) {
  if (specifier.startsWith("file:")) {
    return { fileUrl: specifier };
  }
  if (specifier.startsWith("node:") || specifier.startsWith("data:")) {
    return null;
  }

  if (specifier.startsWith(".") || path.isAbsolute(specifier)) {
    const parentDir = parentURL && parentURL.startsWith("file:") ? path.dirname(fileURLToPath(parentURL)) : PROJECT_DIR;
    return resolveCandidate(path.resolve(parentDir, specifier));
  }

  const state = ensureTsState();
  if (state.compiledPaths.length > 0) {
    const pathLookupStart = TRACE_ENABLED ? process.hrtime.bigint() : 0n;
    const pathMatch = resolveTsconfigPath(specifier, state);
    if (TRACE_ENABLED) {
      traceEvent("tsconfig_paths", pathLookupStart, {
        specifier,
        hit: pathMatch !== null,
        result: pathMatch || "",
      });
    }
    if (pathMatch) {
      return pathMatch;
    }
  } else if (TRACE_ENABLED) {
    traceEvent("tsconfig_paths", process.hrtime.bigint(), {
      specifier,
      hit: false,
      result: "",
    });
  }

  if (state.baseUrlDir !== null) {
    const baseMatch = resolveCandidate(path.resolve(state.baseUrlDir, specifier));
    if (baseMatch) {
      return baseMatch;
    }
  }

  return null;
}

function resolveTsconfigPath(specifier, state) {
  let selected = null;
  let selectedStar = "";
  for (const entry of state.compiledPaths) {
    if (entry.star === -1) {
      if (entry.pattern === specifier) {
        selected = entry;
        selectedStar = "";
        break;
      }
      continue;
    }
    if (
      specifier.length < entry.prefix.length + entry.suffix.length ||
      !specifier.startsWith(entry.prefix) ||
      !specifier.endsWith(entry.suffix)
    ) {
      continue;
    }
    if (!selected || entry.star > selected.star) {
      selected = entry;
      selectedStar = specifier.slice(entry.prefix.length, specifier.length - entry.suffix.length);
    }
  }
  if (!selected) return null;
  for (const { target, star } of selected.targets) {
    const substituted =
      star === -1 ? target : target.slice(0, star) + selectedStar + target.slice(star + 1);
    const resolved = resolveCandidate(path.resolve(state.pathsBaseDir, substituted));
    if (resolved) return resolved;
  }

  return null;
}

const NON_ASCII_RE = /[^\x00-\x7f]/;
const MISSING_DIR_SENTINEL = Object.freeze({ missing: true });

function getDirEntries(dir) {
  const observedAtMs = Date.now();
  const dirSt = statBigIntNoThrow(dir);
  if (!dirSt || !dirSt.isDirectory()) {
    DIR_ENTRIES_CACHE.delete(dir);
    return MISSING_DIR_SENTINEL;
  }
  const latestChangeMs = Math.max(Number(dirSt.mtimeNs) / 1e6, Number(dirSt.ctimeNs) / 1e6);
  if (latestChangeMs >= observedAtMs - RACILY_CLEAN_GUARD_MS) {
    DIR_ENTRIES_CACHE.delete(dir);
    return null;
  }
  const cached = DIR_ENTRIES_CACHE.get(dir);
  if (
    cached !== undefined &&
    cached.mtimeNs === dirSt.mtimeNs &&
    cached.ctimeNs === dirSt.ctimeNs
  ) {
    return cached;
  }
  try {
    const raw = fs.readdirSync(dir, { withFileTypes: true });
    const exact = new Map();
    const lower = new Map();
    for (let i = 0; i < raw.length; i += 1) {
      const entry = raw[i];
      const kind = entry.isFile()
        ? 1
        : entry.isDirectory()
          ? 2
          : entry.isSymbolicLink()
            ? 3
            : 0;
      exact.set(entry.name, kind);
      const key = entry.name.toLowerCase();
      if (!lower.has(key)) {
        lower.set(key, kind);
      }
      if (NON_ASCII_RE.test(entry.name)) {
        const nfcKey = entry.name.normalize("NFC").toLowerCase();
        if (!lower.has(nfcKey)) {
          lower.set(nfcKey, kind);
        }
      }
    }
    const record = {
      exact,
      lower,
      mtimeNs: dirSt.mtimeNs,
      ctimeNs: dirSt.ctimeNs,
    };
    DIR_ENTRIES_CACHE.set(dir, record);
    return record;
  } catch (_error) {
    return null;
  }
}

function lookupDirEntry(record, name) {
  const kind = record.exact.get(name);
  if (kind !== undefined) {
    return { kind, exact: true };
  }
  const lowerKind = record.lower.get(name.toLowerCase());
  if (lowerKind !== undefined) {
    return { kind: lowerKind, exact: false };
  }
  if (NON_ASCII_RE.test(name)) {
    const nfcKind = record.lower.get(name.normalize("NFC").toLowerCase());
    if (nfcKind !== undefined) {
      return { kind: nfcKind, exact: false };
    }
  }
  return null;
}

function resolveCandidateDirect(candidate) {
  const direct = statNoThrow(candidate);
  if (direct && direct.isFile()) {
    return candidate;
  }
  for (let i = 0; i < JS_EXTS.length; i += 1) {
    const withExt = `${candidate}${JS_EXTS[i]}`;
    const st = statNoThrow(withExt);
    if (st && st.isFile()) {
      return withExt;
    }
  }
  if (direct && direct.isDirectory()) {
    for (let i = 0; i < JS_EXTS.length; i += 1) {
      const index = path.join(candidate, `index${JS_EXTS[i]}`);
      const st = statNoThrow(index);
      if (st && st.isFile()) {
        return index;
      }
    }
  }
  return null;
}

function resolveCandidate(candidate) {
  const parent = path.dirname(candidate);
  const base = path.basename(candidate);
  const entries = getDirEntries(parent);
  if (entries === MISSING_DIR_SENTINEL) {
    return null;
  }
  if (entries === null) {
    return resolveCandidateDirect(candidate);
  }

  const directMatch = lookupDirEntry(entries, base);
  let directIsDir = false;
  if (directMatch !== null) {
    if (directMatch.exact && directMatch.kind === 1) {
      return candidate;
    }
    if (directMatch.exact && directMatch.kind === 2) {
      directIsDir = true;
    } else {
      // Symlinks (3), DT_UNKNOWN (0), and case-folded hits must verify with stat.
      const direct = statNoThrow(candidate);
      if (direct && direct.isFile()) {
        return candidate;
      }
      directIsDir = Boolean(direct && direct.isDirectory());
    }
  }

  for (let i = 0; i < JS_EXTS.length; i += 1) {
    const ext = JS_EXTS[i];
    const name = `${base}${ext}`;
    const match = lookupDirEntry(entries, name);
    if (match === null) {
      continue;
    }
    if (match.exact && match.kind === 1) {
      return `${candidate}${ext}`;
    }
    if (!match.exact || match.kind === 3 || match.kind === 0) {
      const withExt = `${candidate}${ext}`;
      const st = statNoThrow(withExt);
      if (st && st.isFile()) {
        return withExt;
      }
    }
  }

  if (directIsDir) {
    const childEntries = getDirEntries(candidate);
    if (childEntries === null) {
      for (let i = 0; i < JS_EXTS.length; i += 1) {
        const index = path.join(candidate, `index${JS_EXTS[i]}`);
        const st = statNoThrow(index);
        if (st && st.isFile()) {
          return index;
        }
      }
    } else if (childEntries !== MISSING_DIR_SENTINEL) {
      for (let i = 0; i < JS_EXTS.length; i += 1) {
        const ext = JS_EXTS[i];
        const name = `index${ext}`;
        const match = lookupDirEntry(childEntries, name);
        if (match === null) {
          continue;
        }
        if (match.exact && match.kind === 1) {
          return path.join(candidate, name);
        }
        if (!match.exact || match.kind === 3 || match.kind === 0) {
          const index = path.join(candidate, name);
          const st = statNoThrow(index);
          if (st && st.isFile()) {
            return index;
          }
        }
      }
    }
  }

  // Non-ASCII specifiers may match filesystem Unicode folding rules (e.g.
  // Greek final sigma on APFS) that JS toLowerCase() + NFC cannot mirror.
  if (NON_ASCII_RE.test(base)) {
    return resolveCandidateDirect(candidate);
  }

  return null;
}

function statNoThrow(candidate) {
  try {
    return fs.statSync(candidate, { throwIfNoEntry: false });
  } catch (_error) {
    return undefined;
  }
}

function statBigIntNoThrow(candidate) {
  try {
    return fs.statSync(candidate, { bigint: true, throwIfNoEntry: false });
  } catch (_error) {
    return undefined;
  }
}

function traceEvent(phase, startNs, fields) {
  if (!TRACE_ENABLED) {
    return;
  }
  const event = {
    event: "lpm_ts_runtime",
    phase,
    pid: process.pid,
    durationNs: Number(process.hrtime.bigint() - startNs),
    ...fields,
  };
  traceWrite(`${JSON.stringify(event)}\n`);
}

function traceWrite(line) {
  if (TRACE_FILE) {
    try {
      if (traceFd === null) {
        traceFd = fs.openSync(TRACE_FILE, "a", 0o600);
        process.once("exit", closeTraceFile);
      }
      fs.writeSync(traceFd, line);
      return;
    } catch (_error) {
      TRACE_FILE = "";
    }
  }
  try {
    process.stderr.write(line);
  } catch (_error) {
    // Tracing is diagnostic-only; runtime behavior must not depend on stderr.
  }
}

function closeTraceFile() {
  if (traceFd === null) {
    return;
  }
  try {
    fs.closeSync(traceFd);
  } catch (_error) {
    // Ignore close failures for diagnostic trace output.
  }
  traceFd = null;
}
