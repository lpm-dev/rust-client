#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  PLATFORM_PACKAGES,
  assertCliVersion,
  parseReleaseVersion,
  runtimePlatformKey,
} from "./release-artifacts.mjs";
import { npmInvocation } from "./npm-invocation.mjs";

const APPLE_SERVICE_RETRY = fileURLToPath(
  new URL("../../scripts/ci/with-apple-service-retry.sh", import.meta.url),
);

export function smokeInstall({ tarballsDir, expectedPlatform, expectedVersion, prefix }) {
  const releaseVersion = parseReleaseVersion(expectedVersion);
  const tarballRoot = path.resolve(tarballsDir);
  const manifest = readJson(path.join(tarballRoot, "release-packages.json"));
  if (manifest.schemaVersion !== 1 || manifest.version !== releaseVersion) {
    throw new Error(
      `release package manifest version mismatch: expected ${releaseVersion}, got ${manifest.version}`,
    );
  }

  const runtimeKey = runtimePlatformKey(process.platform, process.arch, detectLinuxLibc());
  if (runtimeKey !== expectedPlatform) {
    throw new Error(`smoke runner is ${runtimeKey}, expected ${expectedPlatform}`);
  }
  const platform = PLATFORM_PACKAGES.find(entry => entry.key === expectedPlatform);
  if (!platform) throw new Error(`unknown release platform: ${expectedPlatform}`);

  const wrapperRecord = findPackageRecord(manifest, "@lpm-registry/cli");
  const platformRecord = findPackageRecord(manifest, platform.packageName);
  const wrapperTarball = verifiedTarballPath(tarballRoot, wrapperRecord);
  const platformTarball = verifiedTarballPath(tarballRoot, platformRecord);
  const installPrefix = prefix
    ? path.resolve(prefix)
    : fs.mkdtempSync(path.join(os.tmpdir(), "lpm release smoke ü-"));
  fs.mkdirSync(installPrefix, { recursive: true });

  let succeeded = false;
  try {
    const npm = npmInvocation();
    if (process.platform === "win32") {
      assertRegularFile(npm.argsPrefix[0], "npm CLI entry point");
    }
    runChecked(
      npm.command,
      [
        ...npm.argsPrefix,
        "install",
        "--prefix",
        installPrefix,
        "--offline",
        "--ignore-scripts=false",
        "--no-audit",
        "--no-fund",
        "--no-package-lock",
        "--no-save",
        "--progress=false",
        wrapperTarball,
        platformTarball,
      ],
      {
        cwd: installPrefix,
        env: {
          ...process.env,
          NO_COLOR: "1",
          NPM_CONFIG_OFFLINE: "true",
          NPM_CONFIG_REGISTRY: "http://127.0.0.1:9/",
        },
      },
    );

    const nodeModules = path.join(installPrefix, "node_modules");
    const wrapperRoot = path.join(nodeModules, "@lpm-registry", "cli");
    const nativeRoot = path.join(nodeModules, "@lpm-registry", `cli-${expectedPlatform}`);
    assertDirectory(wrapperRoot, "installed wrapper package");
    assertDirectory(nativeRoot, "installed native platform package");

    for (const candidate of PLATFORM_PACKAGES) {
      if (candidate.key === expectedPlatform) continue;
      const incompatible = path.join(nodeModules, "@lpm-registry", `cli-${candidate.key}`);
      if (fs.existsSync(incompatible)) {
        throw new Error(`npm installed incompatible platform package ${candidate.packageName}`);
      }
    }

    verifyInstalledBinaries({ platform, platformRecord, nativeRoot, wrapperRoot });
    verifyPlatformSignatures({ platform, nativeRoot, wrapperRoot, expectedVersion: releaseVersion });
    verifyGeneratedCommands({ installPrefix, expectedVersion: releaseVersion });

    succeeded = true;
    console.log(`release npm smoke passed for ${expectedPlatform} in ${installPrefix}`);
    return { installPrefix, platform: expectedPlatform, version: releaseVersion };
  } finally {
    if (succeeded && !prefix) {
      fs.rmSync(installPrefix, { recursive: true, force: true });
    } else if (!succeeded) {
      console.error(`release npm smoke prefix retained for diagnosis: ${installPrefix}`);
    }
  }
}

function verifyInstalledBinaries({ platform, platformRecord, nativeRoot, wrapperRoot }) {
  for (const mapping of platform.binaries) {
    const record = platformRecord.binaries?.[mapping.destination];
    if (!record?.sha256) {
      throw new Error(`release manifest is missing the hash for ${mapping.destination}`);
    }
    const installed = path.join(nativeRoot, mapping.destination);
    assertRegularFile(installed, `installed ${platform.packageName}/${mapping.destination}`);
    assertFileHash(installed, record.sha256);

    if (platform.os === "darwin" || mapping.destination.startsWith("lpm-sandbox-helper")) continue;
    const extension = path.extname(mapping.destination);
    for (const command of [`lpm${extension}`, `lpx${extension}`]) {
      const staged = path.join(wrapperRoot, "bin", command);
      assertRegularFile(staged, `postinstall-staged ${command}`);
      assertFileHash(staged, record.sha256);
    }
  }

  if (platform.os === "darwin") {
    const internalExecutable = path.join(
      nativeRoot,
      "LPM CLI.app",
      "Contents",
      "MacOS",
      "lpm-rs",
    );
    for (const command of ["lpm", "lpx"]) {
      const staged = path.join(wrapperRoot, "bin", command);
      if (!fs.lstatSync(staged).isSymbolicLink()) {
        throw new Error(`postinstall-staged ${command} is not a symbolic link`);
      }
      if (fs.realpathSync(staged) !== fs.realpathSync(internalExecutable)) {
        throw new Error(`postinstall-staged ${command} does not preserve the app bundle`);
      }
    }
  }
}

function verifyPlatformSignatures({ platform, nativeRoot, wrapperRoot, expectedVersion }) {
  if (platform.os === "darwin") {
    const appBundle = path.join(nativeRoot, "LPM CLI.app");
    const internalExecutable = path.join(appBundle, "Contents", "MacOS", "lpm-rs");
    const infoPlist = path.join(appBundle, "Contents", "Info.plist");
    for (const binary of [appBundle, internalExecutable]) {
      runChecked("codesign", ["--verify", "--strict", "--verbose=4", binary]);
    }
    assertRegularFile(infoPlist, "installed macOS Info.plist");
    const shortVersion = runChecked("/usr/libexec/PlistBuddy", [
      "-c",
      "Print :CFBundleShortVersionString",
      infoPlist,
    ]).stdout.trim();
    const bundleVersion = runChecked("/usr/libexec/PlistBuddy", [
      "-c",
      "Print :CFBundleVersion",
      infoPlist,
    ]).stdout.trim();
    const expectedBundleVersion = expectedVersion.split(/[-+]/, 1)[0];
    if (shortVersion !== expectedVersion) {
      throw new Error(
        `installed macOS Info.plist CFBundleShortVersionString mismatch: expected ${expectedVersion}, got ${shortVersion}`,
      );
    }
    if (bundleVersion !== expectedBundleVersion) {
      throw new Error(
        `installed macOS Info.plist CFBundleVersion mismatch: expected ${expectedBundleVersion}, got ${bundleVersion}`,
      );
    }
    assertRegularFile(
      path.join(appBundle, "Contents", "embedded.provisionprofile"),
      "installed macOS provisioning profile",
    );
    assertRegularFile(
      path.join(appBundle, "Contents", "Resources", "LPMCLI.icns"),
      "installed macOS application icon",
    );
    assertRegularFile(
      path.join(appBundle, "Contents", "CodeResources"),
      "installed macOS notarization ticket",
    );
    const ticketValidation = runChecked(APPLE_SERVICE_RETRY, ["stapler", "validate", appBundle]);
    process.stderr.write(ticketValidation.stderr);
    runChecked("/usr/sbin/spctl", [
      "--assess",
      "--type",
      "execute",
      "--verbose=4",
      appBundle,
    ]);
    for (const command of ["lpm", "lpx"]) {
      runChecked("codesign", [
        "--verify",
        "--strict",
        "--verbose=4",
        fs.realpathSync(path.join(wrapperRoot, "bin", command)),
      ]);
    }
  }

  if (platform.os === "win32") {
    const signatureTargets = [
      path.join(nativeRoot, "lpm.exe"),
      path.join(nativeRoot, "lpm-sandbox-helper.exe"),
      path.join(wrapperRoot, "bin", "lpm.exe"),
      path.join(wrapperRoot, "bin", "lpx.exe"),
    ];
    runChecked(
      "pwsh.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$files = $env:LPM_SMOKE_SIGNATURE_TARGETS | ConvertFrom-Json; " +
          "foreach ($file in $files) { " +
          "$signature = Get-AuthenticodeSignature -FilePath $file; " +
          "if ($signature.Status -ne 'Valid') { throw \"Invalid Authenticode signature for $file`: $($signature.Status)\" }; " +
          "if ($null -eq $signature.TimeStamperCertificate) { throw \"Missing Authenticode timestamp for $file\" } " +
          "}",
      ],
      {
        env: {
          ...process.env,
          LPM_SMOKE_SIGNATURE_TARGETS: JSON.stringify(signatureTargets),
        },
      },
    );
  }
}

function verifyGeneratedCommands({ installPrefix, expectedVersion }) {
  const binDir = path.join(installPrefix, "node_modules", ".bin");
  if (process.platform === "win32") {
    const cmdLpm = path.join(binDir, "lpm.cmd");
    const cmdLpx = path.join(binDir, "lpx.cmd");
    const psLpm = path.join(binDir, "lpm.ps1");
    const bashLpm = path.join(binDir, "lpm");
    for (const command of [cmdLpm, cmdLpx, psLpm, bashLpm]) {
      assertRegularFile(command, "npm-generated Windows command shim");
    }

    const cmdVersion = runWindowsCommand(cmdLpm, ["--version"]);
    assertCliVersion(cmdVersion.stdout, expectedVersion);
    assertCliVersion(runWindowsCommand(cmdLpx, ["--version"]).stdout, expectedVersion);
    runWindowsCommand(cmdLpx, ["--help"]);

    const powerShellVersion = runChecked(
      "pwsh.exe",
      ["-NoProfile", "-NonInteractive", "-File", psLpm, "--version"],
    );
    assertCliVersion(powerShellVersion.stdout, expectedVersion);

    const gitBash = "C:\\Program Files\\Git\\bin\\bash.exe";
    assertRegularFile(gitBash, "Git Bash executable");
    const bashVersion = runChecked(
      gitBash,
      ["-lc", 'binary=$(cygpath -u "$1"); "$binary" --version', "--", bashLpm],
    );
    assertCliVersion(bashVersion.stdout, expectedVersion);
    return;
  }

  const lpm = path.join(binDir, "lpm");
  const lpx = path.join(binDir, "lpx");
  const version = runChecked(lpm, ["--version"]);
  assertCliVersion(version.stdout, expectedVersion);
  assertCliVersion(runChecked(lpx, ["--version"]).stdout, expectedVersion);
  runChecked(lpx, ["--help"]);
}

// cmd.exe parses its command line itself. It expands `%` variables even inside
// quotes, `call` doubles carets, npm's shims set `dp0` from their own path
// without quotes, and Node quotes only arguments that contain whitespace or
// quotes, so unquoted `,;=` split a word. `/V:OFF` keeps `!` literal even where
// the registry enables delayed expansion.
const CMD_RESERVED = /["%&<>^|,;=\r\n]/;

export function windowsCommandInvocation(command, args) {
  for (const value of [command, ...args]) {
    if (CMD_RESERVED.test(value)) {
      throw new Error(`cmd.exe would reinterpret a character in ${JSON.stringify(value)}`);
    }
  }
  return {
    command: "cmd.exe",
    args: ["/D", "/V:OFF", "/S", "/C", "call", command, ...args],
  };
}

function runWindowsCommand(command, args) {
  const invocation = windowsCommandInvocation(command, args);
  return checkedResult(
    command,
    spawnSync(invocation.command, invocation.args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }),
  );
}

function verifiedTarballPath(root, record) {
  if (!record.tarball || path.basename(record.tarball) !== record.tarball) {
    throw new Error(`unsafe tarball path in release manifest: ${record.tarball}`);
  }
  const tarball = path.join(root, record.tarball);
  assertRegularFile(tarball, `release tarball ${record.tarball}`);
  assertFileHash(tarball, record.sha256);
  return tarball;
}

function findPackageRecord(manifest, name) {
  const matches = (manifest.packages ?? []).filter(pkg => pkg.name === name);
  if (matches.length !== 1) {
    throw new Error(`release manifest must contain exactly one ${name} package`);
  }
  return matches[0];
}

function detectLinuxLibc() {
  if (process.platform !== "linux") return undefined;
  return process.report?.getReport?.().header?.glibcVersionRuntime ? "glibc" : "musl";
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function assertDirectory(directory, label) {
  const metadata = fs.statSync(directory, { throwIfNoEntry: false });
  if (!metadata?.isDirectory()) throw new Error(`${label} is missing: ${directory}`);
}

function assertRegularFile(file, label) {
  const metadata = fs.statSync(file, { throwIfNoEntry: false });
  if (!metadata?.isFile()) throw new Error(`${label} is missing: ${file}`);
}

function assertFileHash(file, expected) {
  const actual = sha256File(file);
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${file}: expected ${expected}, got ${actual}`);
  }
}

function sha256File(file) {
  const hash = crypto.createHash("sha256");
  const descriptor = fs.openSync(file, "r");
  const buffer = Buffer.allocUnsafe(64 * 1024);
  try {
    for (;;) {
      const bytesRead = fs.readSync(descriptor, buffer, 0, buffer.length);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(descriptor);
  }
  return hash.digest("hex");
}

function runChecked(command, args, options = {}) {
  return checkedResult(
    command,
    spawnSync(command, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      ...options,
    }),
  );
}

function checkedResult(command, result) {
  if (result.error) {
    throw new Error(`failed to run ${command}: ${result.error.message}`, { cause: result.error });
  }
  if (result.status !== 0) {
    throw new Error(
      `${command} exited with status ${result.status}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
    );
  }
  return result;
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index];
    const value = argv[index + 1];
    if (!key?.startsWith("--") || value === undefined) {
      throw new Error(`invalid argument: ${key}`);
    }
    options[key.slice(2)] = value;
  }
  for (const required of ["tarballs", "platform", "version"]) {
    if (!options[required]) throw new Error(`--${required} is required`);
  }
  return {
    tarballsDir: options.tarballs,
    expectedPlatform: options.platform,
    expectedVersion: options.version,
    prefix: options.prefix,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    smokeInstall(parseArguments(process.argv.slice(2)));
  } catch (error) {
    console.error(`smoke-install: ${error.message}`);
    process.exit(1);
  }
}
