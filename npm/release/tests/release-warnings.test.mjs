import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const workflow = (name) =>
  fs.readFileSync(path.join(repoRoot, ".github/workflows", name), "utf8").replaceAll("\r\n", "\n");
const job = (source, name, nextName) => {
  const start = source.indexOf(`\n  ${name}:\n`);
  const end = source.indexOf(`\n  ${nextName}:\n`, start + 1);
  assert.notEqual(start, -1, `missing ${name} job`);
  assert.notEqual(end, -1, `missing ${nextName} job`);
  return source.slice(start, end);
};

test("PR CI rejects release-profile warnings on every supported operating system", () => {
  const ci = workflow("ci.yml");
  const check = job(ci, "release-check", "lint");
  assert.deepEqual(
    check.match(/^ {4}(?:needs|if):.*$/gm),
    ["    needs: plan", "    if: needs.plan.outputs.tier == 'true'"],
    "release warnings run in the pull request tier, which skips only draft PRs",
  );
  assert.doesNotMatch(check, /^ +continue-on-error:/m);
  assert.match(check, /os: \[ubuntu-latest, windows-latest\]/);
  assert.match(check, /RUSTFLAGS: "-D warnings"/);
  assert.match(check, /cargo check --locked --release -p lpm-cli -p lpm-sandbox --bins/);
  // macOS checks them in its build checks job, so a pull request waits for
  // one macOS runner instead of two.
  const macos = job(ci, "macos-build-checks", "macos-build-checks-retry");
  const step = macos.match(/^      - name: Check release binaries without warnings\n((?:        .*\n)+)/m)?.[1] ?? "";
  assert.match(step, /^        env:\n          RUSTFLAGS: "-D warnings"\n/m);
  assert.match(step, /^        run: cargo check --locked --release -p lpm-cli -p lpm-sandbox --bins$/m);
});

test("native release builds reject compiler warnings for the CLI and sandbox helper", () => {
  const source = workflow("release.yml");
  for (const [name, nextName] of [["build", "notarize-macos"], ["build-windows", "sign-windows"]]) {
    assert.match(job(source, name, nextName), /RUSTFLAGS: "-D warnings"/);
  }
});

test("portable Linux release containers inherit strict compiler warnings", () => {
  const build = job(workflow("release.yml"), "build", "notarize-macos");
  assert.match(build, /--env RUSTFLAGS \\/);
});
