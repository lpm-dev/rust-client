import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

test("release verification reruns every release-critical CI policy gate", () => {
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const start = workflow.indexOf("\n  verify:\n");
  const end = workflow.indexOf("\n  verify-windows-filesystem:\n", start + 1);

  assert.notEqual(start, -1, "missing release verification job");
  assert.notEqual(end, -1, "missing job after release verification");

  const verify = workflow.slice(start, end);
  for (const required of [
    /components: clippy, rustfmt/,
    /cargo clippy --workspace --all-targets --locked -- -D warnings/,
    /cargo fmt --check/,
    /python3 scripts\/check-fancy-regex-dependents\.py/,
    /sh tests\/install-sh\/run\.sh/,
    /bash bench\/test-audit-install-args\.sh/,
    /bash bench\/test-local-install\.sh/,
    /bash bench\/test-live-metadata-route\.sh/,
    /bash bench\/test-run-readme\.sh/,
    /node bench\/scripts\/run-install-readiness\.mjs --self-test/,
    /node bench\/scripts\/run-runtime-readiness\.mjs --self-test/,
    /npm --prefix npm\/cli test/,
    /npm --prefix npm\/cli run pack:check/,
    /cargo nextest run --locked --workspace --features lpm-cli\/internal-test-sigstore-mock --no-run/,
    /scripts\/ci\/with-hermetic-workflow-cli\.sh --prebuilt python3 scripts\/ci\/nextest-run\.py --locked --workspace --features lpm-cli\/internal-test-sigstore-mock --ignore-default-filter/,
    /cargo build --locked -p lpm-cli --bin lpm-rs/,
    /^\s*run:\s*python3 scripts\/ci\/nextest-run\.py --locked -p lpm-cli --bin lpm-rs --no-fail-fast(?![^\n]*(?:--(?:all-)?features|\s-F(?:\s|=|$)|with-hermetic-workflow-cli))/m,
    /^\s*run:\s*python3 scripts\/ci\/nextest-run\.py --locked -p lpm-cli-core --lib --no-fail-fast(?![^\n]*(?:--(?:all-)?features|\s-F(?:\s|=|$)|with-hermetic-workflow-cli))/m,
    /^\s*run:\s*python3 scripts\/ci\/nextest-run\.py --locked -p lpm-sigstore --lib --no-fail-fast(?![^\n]*(?:--(?:all-)?features|\s-F(?:\s|=|$)|with-hermetic-workflow-cli))/m,
  ]) {
    assert.match(verify, required);
  }

  const fullNextest = verify.indexOf("Full workspace nextest");
  const shippedBuild = verify.indexOf("cargo build --locked -p lpm-cli --bin lpm-rs");
  const plainCliUnitTests = verify.indexOf(
    "python3 scripts/ci/nextest-run.py --locked -p lpm-cli --bin lpm-rs",
  );
  const plainCliCoreUnitTests = verify.indexOf(
    "python3 scripts/ci/nextest-run.py --locked -p lpm-cli-core --lib",
  );
  const plainSigstoreUnitTests = verify.indexOf(
    "python3 scripts/ci/nextest-run.py --locked -p lpm-sigstore --lib",
  );
  const auditFixtures = verify.indexOf("Audit-scale workflow fixtures");
  assert.ok(
    fullNextest < shippedBuild && shippedBuild < auditFixtures,
    "shipped lpm-rs must be rebuilt after full workspace nextest and before audit-scale fixtures",
  );
  assert.ok(
    fullNextest < plainCliUnitTests && plainCliUnitTests < auditFixtures,
    "feature-free lpm-cli unit tests must run in release verification",
  );
  assert.ok(
    fullNextest < plainCliCoreUnitTests && plainCliCoreUnitTests < auditFixtures,
    "feature-free lpm-cli-core unit tests must run in release verification",
  );
  assert.ok(
    fullNextest < plainSigstoreUnitTests && plainSigstoreUnitTests < auditFixtures,
    "feature-free lpm-sigstore unit tests must run in release verification",
  );
});
