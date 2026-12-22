import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import test from "node:test";
import { PLATFORMS, detectLinuxLibc, platformKey } from "../bin/native.js";

const wrapperRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("lpx launcher starts the packaged binary under the lpx name with argv unchanged", t => {
  const { root, wrapperRoot: installedWrapper } = makeRunnableInstall();
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const printStart = "console.log(JSON.stringify([process.argv0, process.argv.slice(1)]))";
  const run = command =>
    spawnSync(
      process.execPath,
      [path.join(installedWrapper, "bin", command), "-e", printStart, "--", "--version"],
      { encoding: "utf8", env: withoutBinaryOverride() },
    );

  const lpx = run("lpx");
  assert.equal(lpx.status, 0, lpx.stderr);
  assert.deepEqual(JSON.parse(lpx.stdout), ["lpx", ["--version"]]);

  const lpm = run("lpm");
  assert.equal(lpm.status, 0, lpm.stderr);
  const [lpmName] = JSON.parse(lpm.stdout);
  assert.notEqual(path.parse(lpmName).name, "lpx");
});

function withoutBinaryOverride() {
  const env = { ...process.env };
  delete env.LPM_BINARY_PATH;
  return env;
}

// The wrapper next to this machine's platform package, with Node standing in
// for the native binary because it can report the name it was started under.
function makeRunnableInstall() {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "lpm-runnable-wrapper-")));
  const scope = path.join(root, "node_modules", "@lpm-registry");
  const installedWrapper = path.join(scope, "cli");
  fs.cpSync(path.join(wrapperRoot, "bin"), path.join(installedWrapper, "bin"), { recursive: true });
  fs.copyFileSync(path.join(wrapperRoot, "package.json"), path.join(installedWrapper, "package.json"));

  const spec = PLATFORMS[platformKey(process.platform, os.arch(), detectLinuxLibc())];
  const packageDir = path.join(scope, path.basename(spec.pkg));
  const executable = path.join(packageDir, spec.binary);
  fs.mkdirSync(path.dirname(executable), { recursive: true });
  fs.writeFileSync(path.join(packageDir, "package.json"), JSON.stringify({ name: spec.pkg, version: "1.0.0" }));
  if (process.platform === "win32") {
    fs.copyFileSync(process.execPath, executable);
  } else {
    fs.symlinkSync(process.execPath, executable);
  }
  return { root, wrapperRoot: installedWrapper };
}
