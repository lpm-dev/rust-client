import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import test from "node:test";
import {
  LpmWrapperError,
  PLATFORMS,
  detectLinuxLibc,
  isTranslatedByRosetta,
  platformKey,
  resolveNativeBinary,
  waitThroughConsoleInterrupts,
} from "../bin/native.js";
import {
  UnsupportedMacosError,
  installNativeBinaries,
  isSudoTransition,
} from "../scripts/install-binary.js";

const repoPackageDir = path.dirname(fileURLToPath(import.meta.url));
const wrapperRoot = path.resolve(repoPackageDir, "..");

test("platformKey joins node platform and architecture", () => {
  assert.equal(platformKey("darwin", "arm64"), "darwin-arm64");
  assert.equal(platformKey("linux", "x64", "glibc"), "linux-x64");
  assert.equal(platformKey("win32", "x64"), "win32-x64");
});

test("platformKey distinguishes musl from glibc on Linux x64", () => {
  assert.equal(platformKey("linux", "x64", "musl"), "linux-x64-musl");
});

test("platformKey preserves the unsupported musl ARM64 distinction", () => {
  assert.equal(platformKey("linux", "arm64", "musl"), "linux-arm64-musl");
});

test("detectLinuxLibc identifies glibc from the Node report", () => {
  assert.equal(
    detectLinuxLibc({ header: { glibcVersionRuntime: "2.39" } }),
    "glibc",
  );
});

test("detectLinuxLibc identifies musl when the glibc runtime is absent", () => {
  assert.equal(detectLinuxLibc({ header: {} }), "musl");
});

test("published wrapper manifest stays dependency-free", () => {
  const manifestPath = path.join(wrapperRoot, "package.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.devDependencies, undefined);
  assert.equal(manifest.scripts?.preinstall, undefined);
  assert.equal(manifest.scripts?.install, undefined);
  assert.equal(manifest.scripts?.postinstall, "node scripts/install-binary.js");
  assert.ok(manifest.files.includes("scripts"));
  assert.deepEqual(manifest.bin, {
    lpm: "bin/lpm",
    lpx: "bin/lpx",
  });
  assert.deepEqual(Object.keys(manifest.optionalDependencies).sort(), [
    "@lpm-registry/cli-darwin-arm64",
    "@lpm-registry/cli-darwin-x64",
    "@lpm-registry/cli-linux-arm64",
    "@lpm-registry/cli-linux-x64",
    "@lpm-registry/cli-linux-x64-musl",
    "@lpm-registry/cli-win32-arm64",
    "@lpm-registry/cli-win32-x64",
  ]);
});

test("resolveNativeBinary selects the musl package on Linux x64 musl", () => {
  const root = makePackageTree("linux-x64-musl");
  const requireFn = createFakeRequire(root);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "linux",
    arch: "x64",
    libc: "musl",
    requireFn,
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-linux-x64-musl");
});

test("resolveNativeBinary finds lpm in the matching optional dependency", () => {
  const root = makePackageTree("linux-x64");
  const requireFn = createFakeRequire(root);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "linux",
    arch: "x64",
    requireFn,
    env: {},
  });

  assert.equal(
    resolved.path,
    path.join(
      root,
      "node_modules",
      "@lpm-registry",
      "cli-linux-x64",
      "lpm",
    ),
  );
  assert.equal(resolved.source, "@lpm-registry/cli-linux-x64");
  assert.deepEqual(resolved.argsPrefix, []);
});

test("resolveNativeBinary finds lpm.exe in the Windows ARM64 package", () => {
  const root = makePackageTree("win32-arm64");
  const requireFn = createFakeRequire(root);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "win32",
    arch: "arm64",
    requireFn,
    env: {},
  });

  assert.equal(
    resolved.path,
    path.join(root, "node_modules", "@lpm-registry", "cli-win32-arm64", "lpm.exe"),
  );
  assert.equal(resolved.source, "@lpm-registry/cli-win32-arm64");
});

test("resolveNativeBinary starts the one packaged binary as lpx on every platform", () => {
  for (const [key, spec] of Object.entries(PLATFORMS)) {
    const [platform, arch, musl] = key.split("-");
    const root = makePackageTree(key);
    const resolve = command =>
      resolveNativeBinary({
        command,
        platform,
        arch,
        libc: musl,
        requireFn: createFakeRequire(root),
        env: {},
      });
    const lpm = resolve("lpm");
    const lpx = resolve("lpx");

    assert.equal(lpx.path, lpm.path, key);
    assert.equal(lpx.source, spec.pkg);
    assert.equal(lpm.argv0, undefined, key);
    assert.equal(lpx.argv0, "lpx", key);
    assert.deepEqual(lpx.argsPrefix, [], key);
  }
});

test("resolveNativeBinary uses the executable inside the macOS app bundle", () => {
  const root = makePackageTree("darwin-arm64");
  const requireFn = createFakeRequire(root);

  const lpm = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "arm64",
    requireFn,
    env: {},
  });

  assert.equal(
    lpm.path,
    path.join(
      root,
      "node_modules",
      "@lpm-registry",
      "cli-darwin-arm64",
      "LPM CLI.app",
      "Contents",
      "MacOS",
      "lpm-rs",
    ),
  );
  assert.deepEqual(lpm.argsPrefix, []);
});

test("LPM_BINARY_PATH bypasses package resolution", () => {
  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "linux",
    arch: "x64",
    env: { LPM_BINARY_PATH: "/tmp/lpm-dev-binary" },
    requireFn: createThrowingRequire(),
  });

  assert.equal(resolved.path, "/tmp/lpm-dev-binary");
  assert.equal(resolved.source, "env");
  assert.deepEqual(resolved.argsPrefix, []);
});

test("LPM_BINARY_PATH preserves lpx behavior by prepending dlx", () => {
  const resolved = resolveNativeBinary({
    command: "lpx",
    platform: "linux",
    arch: "x64",
    env: { LPM_BINARY_PATH: "/tmp/lpm-dev-binary" },
    requireFn: createThrowingRequire(),
  });

  assert.equal(resolved.path, "/tmp/lpm-dev-binary");
  assert.deepEqual(resolved.argsPrefix, ["dlx"]);
});

test("missing optional dependency surfaces a reinstall hint", () => {
  assert.throws(
    () =>
      resolveNativeBinary({
        command: "lpm",
        platform: "linux",
        arch: "arm64",
        requireFn: createThrowingRequire(),
        env: {},
      }),
    error => {
      assert.ok(error instanceof LpmWrapperError);
      assert.match(error.message, /cli-linux-arm64/);
      assert.ok(
        error.hints.some(hint => hint.includes("npm install -g @lpm-registry/cli")),
      );
      return true;
    },
  );
});

test("unsupported platforms fail before package resolution", () => {
  assert.throws(
    () =>
      resolveNativeBinary({
        command: "lpm",
        platform: "freebsd",
        arch: "x64",
        requireFn: createThrowingRequire(),
        env: {},
      }),
    /Unsupported platform: freebsd-x64/,
  );
});

test("postinstall identifies only root transitions from a non-root sudo user", () => {
  assert.equal(
    isSudoTransition({ geteuid: () => 0, env: { SUDO_USER: "alice" } }),
    true,
  );
  assert.equal(
    isSudoTransition({ geteuid: () => 501, env: { SUDO_USER: "alice" } }),
    false,
  );
  assert.equal(isSudoTransition({ geteuid: () => 0, env: {} }), false);
  assert.equal(
    isSudoTransition({ geteuid: () => 0, env: { SUDO_USER: "root" } }),
    false,
  );
});

test("postinstall rejects sudo before platform resolution or native staging", () => {
  assert.throws(
    () =>
      installNativeBinaries({
        platform: "freebsd",
        arch: "x64",
        geteuid: () => 0,
        env: { SUDO_USER: "alice" },
      }),
    /does not support npm installation through sudo/,
  );
});

test("postinstall allows an intentional root session without SUDO_USER", () => {
  const result = installNativeBinaries({
    platform: "freebsd",
    arch: "x64",
    geteuid: () => 0,
    env: {},
    logFn() {},
  });

  assert.deepEqual(result, {
    status: "unsupported",
    platform: "freebsd-x64",
    optimized: [],
  });
});

test("lpm wrapper forwards argv to LPM_BINARY_PATH", () => {
  const recorder = makeRecorderBinary();
  const result = spawnSync(process.execPath, ["bin/lpm", "self-update", "--json"], {
    cwd: wrapperRoot,
    env: {
      ...process.env,
      LPM_BINARY_PATH: recorder.binaryPath,
      LPM_RECORDER_OUTPUT: recorder.outputPath,
    },
    encoding: "utf8",
  });

  assert.equal(result.status, 0, result.stderr);
  const payload = JSON.parse(fs.readFileSync(recorder.outputPath, "utf8"));
  assert.deepEqual(payload.argv, ["self-update", "--json"]);
});

test("lpx wrapper runs custom LPM_BINARY_PATH through dlx", () => {
  const recorder = makeRecorderBinary();
  const result = spawnSync(process.execPath, ["bin/lpx", "cowsay", "hello"], {
    cwd: wrapperRoot,
    env: {
      ...process.env,
      LPM_BINARY_PATH: recorder.binaryPath,
      LPM_RECORDER_OUTPUT: recorder.outputPath,
    },
    encoding: "utf8",
  });

  assert.equal(result.status, 0, result.stderr);
  const payload = JSON.parse(fs.readFileSync(recorder.outputPath, "utf8"));
  assert.deepEqual(payload.argv, ["dlx", "cowsay", "hello"]);
});

test("legacy lpm.js wrapper still forwards argv to LPM_BINARY_PATH", () => {
  const recorder = makeRecorderBinary();
  const result = spawnSync(process.execPath, ["bin/lpm.js", "self-update", "--json"], {
    cwd: wrapperRoot,
    env: {
      ...process.env,
      LPM_BINARY_PATH: recorder.binaryPath,
      LPM_RECORDER_OUTPUT: recorder.outputPath,
    },
    encoding: "utf8",
  });

  assert.equal(result.status, 0, result.stderr);
  const payload = JSON.parse(fs.readFileSync(recorder.outputPath, "utf8"));
  assert.deepEqual(payload.argv, ["self-update", "--json"]);
});

test("legacy lpx.js wrapper still preserves dlx argv behavior", () => {
  const recorder = makeRecorderBinary();
  const result = spawnSync(process.execPath, ["bin/lpx.js", "cowsay", "hello"], {
    cwd: wrapperRoot,
    env: {
      ...process.env,
      LPM_BINARY_PATH: recorder.binaryPath,
      LPM_RECORDER_OUTPUT: recorder.outputPath,
    },
    encoding: "utf8",
  });

  assert.equal(result.status, 0, result.stderr);
  const payload = JSON.parse(fs.readFileSync(recorder.outputPath, "utf8"));
  assert.deepEqual(payload.argv, ["dlx", "cowsay", "hello"]);
});

test("postinstall validates and hard-links unix binaries into bin targets", () => {
  const tree = makeInstallTree("linux-x64", {
    version: "1.2.3",
    packageBinaryNames: ["lpm"],
  });

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "linux",
    arch: "x64",
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 1.2.3"),
    logFn() {},
  });

  assert.equal(result.status, "installed");
  assert.deepEqual(
    result.optimized.map(entry => [entry.command, entry.action]),
    [
      ["lpm", "link"],
      ["lpx", "link"],
    ],
  );
  assert.equal(
    fs.statSync(path.join(tree.packageDir, "lpm")).ino,
    fs.statSync(path.join(tree.wrapperRoot, "bin", "lpm")).ino,
  );
  assert.equal(
    fs.statSync(path.join(tree.packageDir, "lpm")).ino,
    fs.statSync(path.join(tree.wrapperRoot, "bin", "lpx")).ino,
  );
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm.js"), "utf8"),
    tree.lpmShim,
  );
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpx.js"), "utf8"),
    tree.lpxShim,
  );
});

test("postinstall stages the musl package on Linux x64 musl", () => {
  const tree = makeInstallTree("linux-x64-musl", {
    version: "1.2.3",
    packageBinaryNames: ["lpm"],
  });

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "linux",
    arch: "x64",
    libc: "musl",
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 1.2.3"),
    logFn() {},
  });

  assert.equal(result.package, "@lpm-registry/cli-linux-x64-musl");
});

test("postinstall keeps the signed macOS bundle intact and creates direct symlinks", () => {
  const tree = makeInstallTree("darwin-arm64", {
    version: "2.0.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "arm64",
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 2.0.0"),
    logFn() {},
  });

  assert.equal(result.status, "installed");
  assert.deepEqual(
    result.optimized.map(entry => [entry.command, entry.action]),
    [
      ["lpm", "symlink"],
      ["lpx", "symlink"],
    ],
  );
  const internalExecutable = path.join(
    tree.packageDir,
    "LPM CLI.app",
    "Contents",
    "MacOS",
    "lpm-rs",
  );
  for (const command of ["lpm", "lpx"]) {
    const commandPath = path.join(tree.wrapperRoot, "bin", command);
    assert.equal(fs.lstatSync(commandPath).isSymbolicLink(), true);
    assert.equal(path.resolve(path.dirname(commandPath), fs.readlinkSync(commandPath)), internalExecutable);
  }
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm.js"), "utf8"),
    tree.lpmShim,
  );
});

test("postinstall retains macOS launcher files for pnpm bin-link compatibility", () => {
  const tree = makeInstallTree("darwin-arm64", {
    version: "2.0.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "arm64",
    env: { npm_config_user_agent: "pnpm/11.3.0 npm/? node/v26.5.0 darwin arm64" },
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 2.0.0"),
    logFn() {},
  });

  assert.deepEqual(
    result.optimized.map(entry => [entry.command, entry.action]),
    [
      ["lpm", "launcher"],
      ["lpx", "launcher"],
    ],
  );
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm"), "utf8"),
    tree.lpmShim,
  );
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpx"), "utf8"),
    tree.lpxShim,
  );
});

test("postinstall keeps windows extensionless JS shims and stages local exe binaries", () => {
  const tree = makeInstallTree("win32-x64", {
    version: "3.0.0",
    packageBinaryNames: ["lpm.exe"],
  });

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "win32",
    arch: "x64",
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 3.0.0"),
    logFn() {},
  });

  assert.equal(result.status, "installed");
  assert.deepEqual(
    result.optimized.map(entry => [entry.command, entry.action]),
    [
      ["lpm", "copy"],
      ["lpx", "copy"],
    ],
  );
  assert.equal(fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm"), "utf8"), tree.lpmShim);
  assert.equal(fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpx"), "utf8"), tree.lpxShim);
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm.js"), "utf8"),
    tree.legacyLpmShim,
  );
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpx.js"), "utf8"),
    tree.legacyLpxShim,
  );
  for (const command of ["lpm.exe", "lpx.exe"]) {
    assert.equal(
      fs.readFileSync(path.join(tree.wrapperRoot, "bin", command), "utf8"),
      fs.readFileSync(path.join(tree.packageDir, "lpm.exe"), "utf8"),
      command,
    );
  }
});

test("postinstall validation failure leaves JS shims in place", () => {
  const tree = makeInstallTree("linux-x64", {
    version: "4.0.0",
    packageBinaryNames: ["lpm"],
  });

  assert.throws(
    () =>
      installNativeBinaries({
        wrapperRoot: tree.wrapperRoot,
        platform: "linux",
        arch: "x64",
        requireFn: createFakeRequire(tree.root),
        spawnSyncFn: createVersionSpawn("lpm 3.9.9"),
        logFn() {},
      }),
    /reported version/,
  );

  assert.equal(fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm"), "utf8"), tree.lpmShim);
  assert.equal(
    fs.readFileSync(path.join(tree.wrapperRoot, "bin", "lpm.js"), "utf8"),
    tree.legacyLpmShim,
  );
});

function makePackageTree(platform) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-wrapper-"));
  const pkgDir = path.join(
    root,
    "node_modules",
    "@lpm-registry",
    `cli-${platform}`,
  );
  fs.mkdirSync(pkgDir, { recursive: true });
  fs.writeFileSync(
    path.join(pkgDir, "package.json"),
    JSON.stringify({ name: `@lpm-registry/cli-${platform}`, version: "1.0.0" }),
  );
  for (const name of ["lpm", "lpm.exe"]) {
    fs.writeFileSync(path.join(pkgDir, name), "");
  }
  const macOSExecutable = path.join(pkgDir, "LPM CLI.app", "Contents", "MacOS", "lpm-rs");
  fs.mkdirSync(path.dirname(macOSExecutable), { recursive: true });
  fs.writeFileSync(macOSExecutable, "");
  return root;
}

function makeInstallTree(platform, { version, packageBinaryNames }) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-install-wrapper-"));
  const wrapperRoot = path.join(root, "node_modules", "@lpm-registry", "cli");
  const packageDir = path.join(
    root,
    "node_modules",
    "@lpm-registry",
    `cli-${platform}`,
  );
  fs.mkdirSync(path.join(wrapperRoot, "bin"), { recursive: true });
  fs.mkdirSync(packageDir, { recursive: true });
  fs.writeFileSync(
    path.join(wrapperRoot, "package.json"),
    JSON.stringify({ name: "@lpm-registry/cli", version }),
  );
  const lpmShim = "#!/usr/bin/env node\nimport { runNativeCommand } from './native.js';\nrunNativeCommand('lpm');\n";
  const lpxShim = "#!/usr/bin/env node\nimport { runNativeCommand } from './native.js';\nrunNativeCommand('lpx');\n";
  const legacyLpmShim = "#!/usr/bin/env node\nimport { runNativeCommand } from './native.js';\nrunNativeCommand('lpm');\n";
  const legacyLpxShim = "#!/usr/bin/env node\nimport { runNativeCommand } from './native.js';\nrunNativeCommand('lpx');\n";
  fs.writeFileSync(path.join(wrapperRoot, "bin", "lpm"), lpmShim);
  fs.writeFileSync(path.join(wrapperRoot, "bin", "lpx"), lpxShim);
  fs.writeFileSync(path.join(wrapperRoot, "bin", "lpm.js"), legacyLpmShim);
  fs.writeFileSync(path.join(wrapperRoot, "bin", "lpx.js"), legacyLpxShim);
  fs.writeFileSync(
    path.join(packageDir, "package.json"),
    JSON.stringify({ name: `@lpm-registry/cli-${platform}`, version }),
  );
  for (const name of packageBinaryNames) {
    const binaryPath = path.join(packageDir, name);
    fs.mkdirSync(path.dirname(binaryPath), { recursive: true });
    fs.writeFileSync(binaryPath, `native ${name} ${version}\n`);
    fs.chmodSync(binaryPath, 0o755);
  }
  return { root, wrapperRoot, packageDir, lpmShim, lpxShim, legacyLpmShim, legacyLpxShim };
}

function createVersionSpawn(stdout) {
  return () => ({
    status: 0,
    signal: null,
    error: undefined,
    stdout,
    stderr: "",
  });
}

function createFakeRequire(root) {
  return {
    resolve(specifier) {
      const packageName = specifier.replace(/\/package\.json$/, "");
      const packagePath = path.join(root, "node_modules", ...packageName.split("/"));
      const packageJsonPath = path.join(packagePath, "package.json");
      if (!fs.existsSync(packageJsonPath)) {
        throw new Error(`Cannot find module ${specifier}`);
      }
      return packageJsonPath;
    },
  };
}

function createThrowingRequire() {
  return {
    resolve(specifier) {
      throw new Error(`Cannot find module ${specifier}`);
    },
  };
}

function makeRecorderBinary() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-recorder-"));
  const binaryPath = path.join(dir, "record-argv.mjs");
  const outputPath = path.join(dir, "argv.json");
  fs.writeFileSync(
    binaryPath,
    [
      "#!/usr/bin/env node",
      "import fs from 'node:fs';",
      "fs.writeFileSync(process.env.LPM_RECORDER_OUTPUT, JSON.stringify({ argv: process.argv.slice(2) }));",
    ].join("\n"),
  );
  fs.chmodSync(binaryPath, 0o755);
  return { binaryPath, outputPath };
}

test("installNativeBinaries refuses macOS older than Sequoia (Darwin 24) before probing the binary", () => {
  assert.throws(
    () =>
      installNativeBinaries({
        platform: "darwin",
        arch: "arm64",
        osRelease: "23.6.0",
        env: {},
        geteuid: () => 501,
        requireFn: createThrowingRequire(),
      }),
    (error) =>
      error instanceof UnsupportedMacosError &&
      error.message.includes("requires macOS 15 (Sequoia) or newer") &&
      error.message.includes("Darwin 23.6.0"),
  );
});

test("installNativeBinaries allows macOS 15 Sequoia (Darwin 24.0.0) past the OS version check", () => {
  assert.throws(
    () =>
      installNativeBinaries({
        platform: "darwin",
        arch: "arm64",
        osRelease: "24.0.0",
        env: {},
        geteuid: () => 501,
        requireFn: createThrowingRequire(),
      }),
    (error) =>
      !(error instanceof UnsupportedMacosError) &&
      error instanceof LpmWrapperError,
  );
});

test("installNativeBinaries honors LPM_BINARY_PATH override on macOS older than Sequoia", () => {
  assert.throws(
    () =>
      installNativeBinaries({
        platform: "darwin",
        arch: "arm64",
        osRelease: "23.6.0",
        env: { LPM_BINARY_PATH: "/nonexistent/custom-lpm" },
        geteuid: () => 501,
        requireFn: createThrowingRequire(),
        spawnSyncFn: () => ({ status: 1, stdout: "", stderr: "probe failed" }),
      }),
    (error) =>
      !(error instanceof UnsupportedMacosError) &&
      error.message.includes("/nonexistent/custom-lpm"),
  );
});

test("resolveNativeBinary enforces macOS 15 for JS launcher installs while honoring LPM_BINARY_PATH", () => {
  assert.throws(
    () =>
      resolveNativeBinary({
        command: "lpm",
        platform: "darwin",
        arch: "arm64",
        osRelease: "23.6.0",
        env: {},
        requireFn: createThrowingRequire(),
      }),
    (error) =>
      error instanceof UnsupportedMacosError &&
      error.message.includes("requires macOS 15 (Sequoia) or newer"),
  );

  const override = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "arm64",
    osRelease: "23.6.0",
    env: { LPM_BINARY_PATH: "/custom/lpm" },
    requireFn: createThrowingRequire(),
  });
  assert.equal(override.path, "/custom/lpm");
  assert.equal(override.source, "env");
});

test("the wrapper waits through console interrupts on Windows only", () => {
  const before = process.listenerCount("SIGINT");
  assert.equal(waitThroughConsoleInterrupts("linux"), false);
  assert.equal(process.listenerCount("SIGINT"), before);

  assert.equal(waitThroughConsoleInterrupts("win32"), true);
  try {
    assert.equal(process.listenerCount("SIGINT"), before + 1);
    assert.equal(process.listenerCount("SIGBREAK"), 1);
  } finally {
    for (const signal of ["SIGINT", "SIGBREAK"]) {
      for (const listener of process.listeners(signal).slice(signal === "SIGINT" ? before : 0)) {
        process.removeListener(signal, listener);
      }
    }
  }
});

test("resolveNativeBinary prefers darwin-arm64 under Rosetta when installed", () => {
  const root = makePackageTree("darwin-arm64");
  const requireFn = createFakeRequire(root);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    wrapperVersion: "1.0.0",
    requireFn,
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-darwin-arm64");
  assert.equal(resolved.platformKey, "darwin-arm64");
});

test("resolveNativeBinary prefers darwin-arm64 over darwin-x64 under Rosetta when both match version", () => {
  const root = makePackageTree("darwin-x64");
  const arm64PkgDir = path.join(root, "node_modules", "@lpm-registry", "cli-darwin-arm64");
  const arm64Bin = path.join(arm64PkgDir, "LPM CLI.app", "Contents", "MacOS", "lpm-rs");
  fs.mkdirSync(path.dirname(arm64Bin), { recursive: true });
  fs.writeFileSync(
    path.join(arm64PkgDir, "package.json"),
    JSON.stringify({ name: "@lpm-registry/cli-darwin-arm64", version: "1.0.0" }),
  );
  fs.writeFileSync(arm64Bin, "#!/bin/sh\necho lpm 1.0.0\n");
  fs.chmodSync(arm64Bin, 0o755);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    wrapperVersion: "1.0.0",
    requireFn: createFakeRequire(root),
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-darwin-arm64");
});

test("resolveNativeBinary rejects a mismatched-version darwin-arm64 package and falls back to darwin-x64", () => {
  const root = makePackageTree("darwin-x64");
  const arm64PkgDir = path.join(root, "node_modules", "@lpm-registry", "cli-darwin-arm64");
  const arm64Bin = path.join(arm64PkgDir, "LPM CLI.app", "Contents", "MacOS", "lpm-rs");
  fs.mkdirSync(path.dirname(arm64Bin), { recursive: true });
  fs.writeFileSync(
    path.join(arm64PkgDir, "package.json"),
    JSON.stringify({ name: "@lpm-registry/cli-darwin-arm64", version: "0.83.0" }),
  );
  fs.writeFileSync(arm64Bin, "#!/bin/sh\necho lpm 0.83.0\n");
  fs.chmodSync(arm64Bin, 0o755);

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    wrapperVersion: "1.0.0",
    requireFn: createFakeRequire(root),
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-darwin-x64");
  assert.equal(resolved.platformKey, "darwin-x64");
});

test("resolveNativeBinary falls back to darwin-x64 under Rosetta when darwin-arm64 binary is missing", () => {
  const root = makePackageTree("darwin-x64");
  const arm64PkgDir = path.join(root, "node_modules", "@lpm-registry", "cli-darwin-arm64");
  fs.mkdirSync(arm64PkgDir, { recursive: true });
  fs.writeFileSync(
    path.join(arm64PkgDir, "package.json"),
    JSON.stringify({ name: "@lpm-registry/cli-darwin-arm64", version: "1.0.0" }),
  );

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    wrapperVersion: "1.0.0",
    requireFn: createFakeRequire(root),
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-darwin-x64");
  assert.equal(resolved.platformKey, "darwin-x64");
});

test("resolveNativeBinary skips sysctl on darwin-x64 when darwin-arm64 is absent", () => {
  const root = makePackageTree("darwin-x64");
  let sysctlCalls = 0;

  const resolved = resolveNativeBinary({
    command: "lpm",
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    requireFn: createFakeRequire(root),
    rosettaSpawnSyncFn: () => {
      sysctlCalls += 1;
      return { status: 0, stdout: "1\n" };
    },
    env: {},
  });

  assert.equal(resolved.source, "@lpm-registry/cli-darwin-x64");
  assert.equal(resolved.platformKey, "darwin-x64");
  assert.equal(sysctlCalls, 0);
});

test("resolveNativeBinary keeps darwin-x64 on native Intel macOS even if darwin-arm64 is present", () => {
  const root = makePackageTree("darwin-arm64");

  assert.throws(
    () =>
      resolveNativeBinary({
        command: "lpm",
        platform: "darwin",
        arch: "x64",
        osRelease: "24.0.0",
        rosetta: false,
        wrapperVersion: "1.0.0",
        requireFn: createFakeRequire(root),
        env: {},
      }),
    error => {
      assert.ok(error instanceof LpmWrapperError);
      assert.match(error.message, /cli-darwin-x64/);
      return true;
    },
  );
});

test("postinstall stages matching-version darwin-arm64 under Rosetta when installed", () => {
  const tree = makeInstallTree("darwin-arm64", {
    version: "0.90.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });
  const logs = [];
  const warnings = [];

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    env: {},
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 0.90.0"),
    geteuid: () => 501,
    logFn: msg => logs.push(msg),
    warnFn: msg => warnings.push(msg),
  });

  assert.equal(result.status, "installed");
  assert.equal(result.platform, "darwin-arm64");
  assert.equal(result.package, "@lpm-registry/cli-darwin-arm64");
  assert.deepEqual(warnings, []);
  assert.ok(logs.some(line => line.includes("@lpm-registry/cli-darwin-arm64")));
});

test("postinstall warns x64 Node users under Rosetta to switch to Apple Silicon Node without suggesting --cpu=arm64", () => {
  const tree = makeInstallTree("darwin-x64", {
    version: "0.90.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });
  const logs = [];
  const warnings = [];

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    env: {},
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 0.90.0"),
    geteuid: () => 501,
    logFn: msg => logs.push(msg),
    warnFn: msg => warnings.push(msg),
  });

  assert.equal(result.status, "installed");
  assert.equal(result.platform, "darwin-x64");
  assert.equal(result.package, "@lpm-registry/cli-darwin-x64");
  assert.ok(
    warnings.some(line => line.includes("Rosetta") && line.includes("Apple Silicon")),
    `expected Rosetta warning, got: ${JSON.stringify(warnings)}`,
  );
  assert.ok(
    warnings.some(line => line.includes("Apple Silicon Node.js")),
    `expected Apple Silicon Node.js guidance, got: ${JSON.stringify(warnings)}`,
  );
  assert.ok(
    !warnings.some(line => line.includes("--cpu=arm64")),
    `must not suggest mixing arm64 LPM with x64 Node via --cpu=arm64: ${JSON.stringify(warnings)}`,
  );
});

test("postinstall skips Rosetta fallback warnings when LPM_BINARY_PATH is set", () => {
  const tree = makeInstallTree("darwin-x64", {
    version: "0.90.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });
  const warnings = [];
  const logs = [];

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: true,
    env: {
      LPM_BINARY_PATH: path.join(
        tree.packageDir,
        "LPM CLI.app",
        "Contents",
        "MacOS",
        "lpm-rs",
      ),
      npm_config_user_agent: "pnpm/12.0.0 npm/? node/v24.0.0 darwin x64",
    },
    requireFn: createThrowingRequire(),
    spawnSyncFn: createVersionSpawn("lpm 0.90.0"),
    geteuid: () => 501,
    logFn: msg => logs.push(msg),
    warnFn: msg => warnings.push(msg),
  });

  assert.equal(result.status, "installed");
  assert.equal(result.package, "env");
  assert.deepEqual(warnings, []);
});

test("postinstall does not warn about Rosetta on native Intel macOS", () => {
  const tree = makeInstallTree("darwin-x64", {
    version: "0.90.0",
    packageBinaryNames: ["LPM CLI.app/Contents/MacOS/lpm-rs"],
  });
  const warnings = [];

  const result = installNativeBinaries({
    wrapperRoot: tree.wrapperRoot,
    platform: "darwin",
    arch: "x64",
    osRelease: "24.0.0",
    rosetta: false,
    env: {},
    requireFn: createFakeRequire(tree.root),
    spawnSyncFn: createVersionSpawn("lpm 0.90.0"),
    geteuid: () => 501,
    logFn() {},
    warnFn: msg => warnings.push(msg),
  });

  assert.equal(result.status, "installed");
  assert.equal(result.package, "@lpm-registry/cli-darwin-x64");
  assert.deepEqual(warnings, []);
});

test("isTranslatedByRosetta probes sysctl only on darwin x64 and fails closed on errors", () => {
  let calls = 0;
  const countingSpawn = () => {
    calls += 1;
    return { status: 0, stdout: "1\n" };
  };

  assert.equal(
    isTranslatedByRosetta({ platform: "linux", arch: "x64", spawnSyncFn: countingSpawn }),
    false,
  );
  assert.equal(
    isTranslatedByRosetta({ platform: "darwin", arch: "arm64", spawnSyncFn: countingSpawn }),
    false,
  );
  assert.equal(calls, 0);

  let invokedCommand = null;
  let invokedArgs = null;
  assert.equal(
    isTranslatedByRosetta({
      platform: "darwin",
      arch: "x64",
      spawnSyncFn: (cmd, args) => {
        invokedCommand = cmd;
        invokedArgs = args;
        return { status: 0, stdout: "1\n" };
      },
    }),
    true,
  );
  assert.equal(invokedCommand, "/usr/sbin/sysctl");
  assert.deepEqual(invokedArgs, ["-in", "sysctl.proc_translated"]);

  assert.equal(
    isTranslatedByRosetta({
      platform: "darwin",
      arch: "x64",
      spawnSyncFn: () => ({ status: 0, stdout: "0\n" }),
    }),
    false,
  );
  assert.equal(
    isTranslatedByRosetta({
      platform: "darwin",
      arch: "x64",
      spawnSyncFn: () => ({ error: new Error("ENOENT"), status: null, stdout: "" }),
    }),
    false,
  );
});

test("resolveNativeBinary reports both darwin packages when neither is installed under Rosetta", () => {
  assert.throws(
    () =>
      resolveNativeBinary({
        command: "lpm",
        platform: "darwin",
        arch: "x64",
        osRelease: "24.0.0",
        rosetta: true,
        requireFn: createThrowingRequire(),
        env: {},
      }),
    error => {
      assert.ok(error instanceof LpmWrapperError);
      assert.match(error.message, /cli-darwin-arm64/);
      assert.match(error.message, /cli-darwin-x64/);
      assert.ok(error.hints.some(hint => hint.includes("Apple Silicon Node.js")));
      assert.ok(!error.hints.some(hint => hint.includes("--cpu=arm64")));
      return true;
    },
  );
});
