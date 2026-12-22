import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const wrapperPackageJsonPath = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "package.json",
);
let cachedOwnWrapperVersion;
const minMacosDarwinMajor = 24; // Darwin 24.x == macOS 15 (Sequoia)

export class UnsupportedMacosError extends Error {
  constructor(darwinRelease) {
    super(
      `LPM CLI requires macOS 15 (Sequoia) or newer (detected Darwin ${darwinRelease}).`,
    );
    this.name = "UnsupportedMacosError";
  }
}

export function assertSupportedMacosVersion({
  platform = process.platform,
  osRelease,
} = {}) {
  const effectiveRelease =
    osRelease ?? (platform === process.platform ? os.release() : undefined);
  if (platform === "darwin" && typeof effectiveRelease === "string") {
    const darwinMajor = Number.parseInt(effectiveRelease.split(".")[0], 10);
    if (Number.isInteger(darwinMajor) && darwinMajor < minMacosDarwinMajor) {
      throw new UnsupportedMacosError(effectiveRelease);
    }
  }
}

export const PLATFORMS = Object.freeze({
  "darwin-arm64": {
    pkg: "@lpm-registry/cli-darwin-arm64",
    binary: "LPM CLI.app/Contents/MacOS/lpm-rs",
  },
  "darwin-x64": {
    pkg: "@lpm-registry/cli-darwin-x64",
    binary: "LPM CLI.app/Contents/MacOS/lpm-rs",
  },
  "linux-arm64": {
    pkg: "@lpm-registry/cli-linux-arm64",
    binary: "lpm",
  },
  "linux-x64": {
    pkg: "@lpm-registry/cli-linux-x64",
    binary: "lpm",
  },
  "linux-x64-musl": {
    pkg: "@lpm-registry/cli-linux-x64-musl",
    binary: "lpm",
  },
  "win32-arm64": {
    pkg: "@lpm-registry/cli-win32-arm64",
    binary: "lpm.exe",
  },
  "win32-x64": {
    pkg: "@lpm-registry/cli-win32-x64",
    binary: "lpm.exe",
  },
});

export function platformKey(
  platform = process.platform,
  arch = os.arch(),
  libc,
) {
  if (platform === "linux" && libc === "musl") {
    return `linux-${arch}-musl`;
  }
  return `${platform}-${arch}`;
}

export function detectLinuxLibc(
  report = process.platform === "linux" ? process.report?.getReport?.() : undefined,
) {
  if (!report) {
    return undefined;
  }
  return report.header?.glibcVersionRuntime ? "glibc" : "musl";
}

export function isTranslatedByRosetta({
  platform = process.platform,
  arch = os.arch(),
  spawnSyncFn = spawnSync,
} = {}) {
  if (platform !== "darwin" || arch !== "x64") {
    return false;
  }
  const result = spawnSyncFn("/usr/sbin/sysctl", ["-in", "sysctl.proc_translated"], {
    stdio: ["ignore", "pipe", "ignore"],
    encoding: "utf8",
    timeout: 1_000,
  });
  return (
    !result.error &&
    result.status === 0 &&
    String(result.stdout ?? "").trim() === "1"
  );
}

export function resolveRosetta({
  platform = process.platform,
  arch = os.arch(),
  rosetta,
  spawnSyncFn = spawnSync,
} = {}) {
  if (rosetta !== undefined) {
    return Boolean(rosetta);
  }
  if (platform !== process.platform || arch !== os.arch()) {
    return false;
  }
  return isTranslatedByRosetta({ platform, arch, spawnSyncFn });
}

function readOwnWrapperVersion() {
  if (cachedOwnWrapperVersion !== undefined) {
    return cachedOwnWrapperVersion;
  }
  try {
    const manifest = JSON.parse(fs.readFileSync(wrapperPackageJsonPath, "utf8"));
    cachedOwnWrapperVersion =
      typeof manifest.version === "string" ? manifest.version : "";
  } catch {
    cachedOwnWrapperVersion = "";
  }
  return cachedOwnWrapperVersion;
}

function tryResolveCandidate(spec, requireFn, expectedVersion) {
  let packageJsonPath;
  try {
    packageJsonPath = requireFn.resolve(`${spec.pkg}/package.json`);
  } catch (error) {
    return { status: "missing", error };
  }

  if (expectedVersion) {
    try {
      const manifest = JSON.parse(fs.readFileSync(packageJsonPath, "utf8"));
      if (manifest.name && manifest.name !== spec.pkg) {
        return { status: "mismatch" };
      }
      if (typeof manifest.version === "string" && manifest.version !== expectedVersion) {
        return { status: "mismatch" };
      }
    } catch {
      return { status: "mismatch" };
    }
  }

  const binaryPath = path.join(path.dirname(packageJsonPath), spec.binary);
  if (!fs.existsSync(binaryPath)) {
    return { status: "missing_binary", spec };
  }

  return { status: "ok", binaryPath };
}

export function resolveNativeBinary(options = {}) {
  const command = options.command ?? "lpm";
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? os.arch();
  const libc = options.libc ?? detectLinuxLibc();
  const requireFn = options.requireFn ?? require;
  const expectedVersion =
    options.wrapperVersion ??
    (options.requireFn === undefined ? readOwnWrapperVersion() : "");

  const override = env.LPM_BINARY_PATH;
  if (override) {
    return {
      path: override,
      source: "env",
      argv0: undefined,
      argsPrefix: command === "lpx" ? ["dlx"] : [],
    };
  }

  assertSupportedMacosVersion({ platform, osRelease: options.osRelease });

  const key = platformKey(platform, arch, libc);
  const spec = PLATFORMS[key];
  if (!spec) {
    throw new LpmWrapperError(
      `Unsupported platform: ${key}`,
      [
        "LPM publishes native npm packages for macOS (x64, arm64), Linux (x64, arm64, x64 musl), and Windows (x64, arm64).",
        "Use another install method from https://github.com/lpm-dev/rust-client.",
      ],
    );
  }

  const makeResolved = (candidateKey, candidateSpec, binaryPath) => ({
    path: binaryPath,
    source: candidateSpec.pkg,
    platformKey: candidateKey,
    // One binary serves both commands: LPM runs as lpx when started under that
    // name. A `dlx` prefix would make `lpx --version` an option of `lpm dlx`.
    argv0: command === "lpx" ? "lpx" : undefined,
    argsPrefix: [],
  });

  if (key === "darwin-x64") {
    const arm64Spec = PLATFORMS["darwin-arm64"];
    // Check whether a matching darwin-arm64 package exists before probing
    // sysctl so native Intel Macs and x64-only installs pay no subprocess cost.
    const arm64Candidate = tryResolveCandidate(arm64Spec, requireFn, expectedVersion);
    let cachedRosetta;
    const isRosetta = () => {
      if (cachedRosetta === undefined) {
        cachedRosetta = resolveRosetta({
          platform,
          arch,
          rosetta: options.rosetta,
          spawnSyncFn: options.rosettaSpawnSyncFn,
        });
      }
      return cachedRosetta;
    };

    if (arm64Candidate.status === "ok" && isRosetta()) {
      return makeResolved("darwin-arm64", arm64Spec, arm64Candidate.binaryPath);
    }

    const x64Candidate = tryResolveCandidate(spec, requireFn, "");
    if (x64Candidate.status === "ok") {
      return makeResolved("darwin-x64", spec, x64Candidate.binaryPath);
    }
    if (x64Candidate.status === "missing_binary") {
      throw new LpmWrapperError(
        `Native package ${spec.pkg} is installed, but ${spec.binary} is missing.`,
        ["Reinstall LPM with `npm install -g @lpm-registry/cli`."],
      );
    }

    if (isRosetta()) {
      if (arm64Candidate.status === "missing_binary") {
        throw new LpmWrapperError(
          `Native package ${arm64Spec.pkg} is installed, but ${arm64Spec.binary} is missing.`,
          ["Reinstall LPM with an Apple Silicon Node.js build (`npm install -g @lpm-registry/cli`)."],
        );
      }
      throw new LpmWrapperError(
        `Native package ${arm64Spec.pkg} (or ${spec.pkg}) is not installed.`,
        [
          "Reinstall with optional dependencies enabled (switch to an Apple Silicon Node.js build to get the native arm64 package):",
          "  npm install -g @lpm-registry/cli",
          "If you used --omit=optional, --no-optional, or a package-manager policy that blocks optional dependencies, remove that setting.",
        ],
        x64Candidate.error,
      );
    }

    throw new LpmWrapperError(
      `Native package ${spec.pkg} is not installed.`,
      [
        "Reinstall with optional dependencies enabled:",
        "  npm install -g @lpm-registry/cli",
        "If you used --omit=optional, --no-optional, or a package-manager policy that blocks optional dependencies, remove that setting.",
      ],
      x64Candidate.error,
    );
  }

  const candidate = tryResolveCandidate(spec, requireFn, "");
  if (candidate.status === "ok") {
    return makeResolved(key, spec, candidate.binaryPath);
  }
  if (candidate.status === "missing_binary") {
    throw new LpmWrapperError(
      `Native package ${spec.pkg} is installed, but ${spec.binary} is missing.`,
      ["Reinstall LPM with `npm install -g @lpm-registry/cli`."],
    );
  }

  throw new LpmWrapperError(
    `Native package ${spec.pkg} is not installed.`,
    [
      "Reinstall with optional dependencies enabled:",
      "  npm install -g @lpm-registry/cli",
      "If you used --omit=optional, --no-optional, or a package-manager policy that blocks optional dependencies, remove that setting.",
    ],
    candidate.error,
  );
}

export function runNativeCommand(command) {
  let native;
  try {
    native = resolveNativeBinary({ command });
  } catch (error) {
    printWrapperError(error);
    process.exit(1);
  }

  const args = native.argsPrefix.concat(process.argv.slice(2));
  waitThroughConsoleInterrupts();
  const result = spawnSync(native.path, args, {
    argv0: native.argv0,
    stdio: "inherit",
    env: process.env,
  });

  if (result.error) {
    console.error(`[lpm] Failed to run native binary at ${native.path}`);
    console.error(`[lpm] ${result.error.message}`);
    process.exit(1);
  }

  if (result.signal) {
    forwardSignalExit(result.signal);
  }

  process.exit(result.status ?? 1);
}

function ignoreInterrupt() {}

// On Windows Ctrl+C reaches every process on the console, and lpm waits for
// its child to end before it does. Listening for it keeps this wrapper from
// ending first and handing the shell back while lpm and its child still
// read the console. Unix delivers it to the whole foreground process group,
// and the wrapper forwards how lpm ended.
export function waitThroughConsoleInterrupts(platform = process.platform) {
  if (platform !== "win32") {
    return false;
  }
  process.on("SIGINT", ignoreInterrupt);
  process.on("SIGBREAK", ignoreInterrupt);
  return true;
}

export class LpmWrapperError extends Error {
  constructor(message, hints = [], cause = undefined) {
    super(message, cause ? { cause } : undefined);
    this.name = "LpmWrapperError";
    this.hints = hints;
  }
}

function printWrapperError(error) {
  if (error instanceof LpmWrapperError) {
    console.error(`[lpm] ${error.message}`);
    for (const hint of error.hints) {
      console.error(`[lpm] ${hint}`);
    }
    return;
  }

  console.error(`[lpm] ${error?.message ?? error}`);
}

function forwardSignalExit(signal) {
  const signalNumber = os.constants.signals[signal];
  if (signalNumber) {
    process.kill(process.pid, signal);
    process.exit(128 + signalNumber);
  }
  process.exit(1);
}
