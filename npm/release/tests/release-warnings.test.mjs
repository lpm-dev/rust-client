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
  assert.doesNotMatch(step, /^        (?:if|continue-on-error):/m, "a release warning must fail the job");
  assert.match(step, /^        run: cargo check --locked --release -p lpm-cli -p lpm-sandbox --bins$/m);
  // A warning that only the release image's SDK raises must fail here, not
  // in release construction.
  const release = job(workflow("release.yml"), "build", "notarize-macos");
  const image = release.match(
    /^ {10}- target: aarch64-apple-darwin\n {12}os: \$\{\{ needs\.release-metadata\.outputs\.channel == 'stable' && vars\.RELEASE_MACOS_ARM64_RUNNER \|\| '(\S+)' \}\}$/m,
  )?.[1];
  assert.ok(image, "release.yml no longer builds aarch64-apple-darwin");
  assert.equal(macos.match(/^ {4}runs-on: (\S+)$/m)?.[1], image);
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
