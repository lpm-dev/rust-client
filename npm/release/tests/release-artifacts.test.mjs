import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PLATFORM_PACKAGES,
  assertCliVersion,
  expectedPackedFiles,
  manifestForRelease,
  parseReleaseVersion,
  runtimePlatformKey,
} from "../release-artifacts.mjs";
import { npmInvocation } from "../npm-invocation.mjs";
import { prepareReleasePackages } from "../prepare-packages.mjs";
import { smokeInstall, windowsCommandInvocation } from "../smoke-install.mjs";

function releaseTargetTimeout(releaseWorkflow, target) {
  const targetMarker = `          - target: ${target}`;
  const targetStart = releaseWorkflow.indexOf(targetMarker);

  assert.notEqual(targetStart, -1, `missing ${target} release target`);

  const nextTarget = releaseWorkflow.indexOf(
    "\n          - target:",
    targetStart + targetMarker.length,
  );

  const targetSource = releaseWorkflow.slice(
    targetStart,
    nextTarget === -1 ? releaseWorkflow.length : nextTarget,
  );
  const timeout = targetSource.match(/^\s+timeout_minutes:\s*(\d+)\s*$/m);

  assert.ok(timeout, `missing ${target} release timeout`);
  return Number(timeout[1]);
}

function releaseJobSource(releaseWorkflow, job, nextJob) {
  const start = releaseWorkflow.indexOf(`\n  ${job}:\n`);
  const end = nextJob
    ? releaseWorkflow.indexOf(`\n  ${nextJob}:\n`, start + 1)
    : releaseWorkflow.length;

  assert.notEqual(start, -1, `missing ${job} job`);
  assert.notEqual(end, -1, `missing ${nextJob} job after ${job}`);
  return releaseWorkflow.slice(start, end);
}

function releaseJobTimeout(releaseWorkflow, job, nextJob) {
  const source = releaseJobSource(releaseWorkflow, job, nextJob);
  const timeout = source.match(/^ {4}timeout-minutes:\s*(\d+)\s*$/m);

  assert.ok(timeout, `missing ${job} timeout`);
  return Number(timeout[1]);
}

test("release versions accept stable and prerelease semver values", () => {
  assert.equal(parseReleaseVersion("0.69.0"), "0.69.0");
  assert.equal(parseReleaseVersion("1.0.0-beta.2"), "1.0.0-beta.2");
});

test("release versions reject tags, traversal, and incomplete versions", () => {
  for (const value of ["v0.69.0", "../0.69.0", "0.69", "0.69.0 latest", ""]) {
    assert.throws(() => parseReleaseVersion(value), /valid npm semver/);
  }
});

test("CI and release Alpine smokes share one immutable Node image pin", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const imagePattern = /node:22-alpine@sha256:[0-9a-f]{64}/g;
  const ciPins =
    fs.readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8").match(imagePattern) ?? [];
  const releasePins =
    fs
      .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
      .match(imagePattern) ?? [];

  assert.equal(ciPins.length, 1);
  assert.equal(releasePins.length, 1);
  assert.deepEqual(releasePins, ciPins);
});

test("Windows release builds keep enough timeout headroom for signing", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const buildTimeout = releaseJobTimeout(releaseWorkflow, "build-windows", "sign-windows");
  const signingTimeout = releaseJobTimeout(
    releaseWorkflow,
    "sign-windows",
    "pack-npm-packages",
  );

  assert.ok(
    buildTimeout >= 60,
    `Windows build timeout must be at least 60 minutes, found ${buildTimeout}`,
  );
  assert.ok(
    signingTimeout >= 20,
    `Windows signing timeout must be at least 20 minutes, found ${signingTimeout}`,
  );
});

test("macOS release builds allow five hours on Apple Silicon and four on Intel for both PGO passes", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const build = releaseJobSource(releaseWorkflow, "build", "sign-macos");
  assert.ok(
    build.includes("\n    timeout-minutes: ${{ matrix.timeout_minutes }}\n"),
    "the build job must use its target-specific timeout",
  );
  for (const [target, minimum] of [
    ["aarch64-apple-darwin", 300],
    ["x86_64-apple-darwin", 240],
  ]) {
    const timeout = releaseTargetTimeout(build, target);
    assert.ok(
      timeout >= minimum && timeout <= 360,
      `${target} release timeout must be ${minimum}–360 minutes, found ${timeout}`,
    );
  }
});

test("macOS CLI releases use the shared LPM Vault Keychain access group", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const entitlementPath = path.join(repoRoot, "macos/lpm.entitlements");
  const entitlements = fs.readFileSync(entitlementPath, "utf8");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );

  assert.match(entitlements, /<key>keychain-access-groups<\/key>/);
  assert.match(entitlements, /823S8YKMRW\.dev\.lpm\.vault\.shared/);
  assert.match(entitlements, /<key>com\.apple\.application-identifier<\/key>/);
  assert.doesNotMatch(entitlements, /com\.apple\.security\.app-sandbox/);
  assert.match(releaseWorkflow, /--entitlements "\$APPLE_CODESIGN_ENTITLEMENTS"/);
  assert.match(releaseWorkflow, /codesign -d --entitlements :-/);
});

test("macOS releases do not publish entitlement-free raw executables", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );
  const cliManifest = fs.readFileSync(
    path.join(repoRoot, "crates/lpm-cli/Cargo.toml"),
    "utf8",
  );
  const vaultManifest = fs.readFileSync(
    path.join(repoRoot, "crates/lpm-vault/Cargo.toml"),
    "utf8",
  );

  assert.doesNotMatch(cliManifest, /legacy-macos-keychain/);
  assert.doesNotMatch(vaultManifest, /legacy-macos-keychain/);
  assert.doesNotMatch(releaseWorkflow, /--target-dir target\/legacy-macos-keychain/);
  assert.match(releaseWorkflow, /name: unsigned-\$\{\{ matrix.binary \}\}\s+path: target\/\$\{\{ matrix.target \}\}\/release\/lpm-rs/);
  assert.match(releaseWorkflow, /download-run-artifact\.sh "unsigned-\$\{MATRIX_BINARY\}" "\$RUNNER_TEMP\/unsigned"/);
  assert.match(releaseWorkflow, /install -m 755 "\$RUNNER_TEMP\/unsigned\/lpm-rs" "\$RUNNER_TEMP\/lpm-rs-app-bundle"/);
  assert.doesNotMatch(releaseWorkflow, /--features legacy-macos-keychain/);
  assert.doesNotMatch(releaseWorkflow, /raw-notary|Sign raw binary|raw artifact|raw binary/i);
  assert.doesNotMatch(releaseWorkflow, /assets\+=\(lpm-darwin-arm64 lpm-darwin-x64\)/);
  assert.match(
    releaseWorkflow,
    /scripts\/assemble-macos-app\.sh" \s*\\\s*"\$RUNNER_TEMP\/lpm-rs-app-bundle" \s*\\\s*"\$APP_BUNDLE"/,
  );
  assert.doesNotMatch(releaseWorkflow, /LPM_RELEASE_SMOKE/);
});

test("macOS release packaging preserves a provisioned app bundle", () => {
  const darwinPackages = PLATFORM_PACKAGES.filter(platform => platform.os === "darwin");

  assert.equal(darwinPackages.length, 2);
  for (const platform of darwinPackages) {
    assert.equal(platform.bundleSource, `${platform.key}/LPM CLI.app`);
    assert.deepEqual(
      platform.binaries.map(binary => binary.destination),
      ["LPM CLI.app/Contents/MacOS/lpm-rs"],
    );
    const source = JSON.parse(
      fs.readFileSync(
        path.resolve(
          path.dirname(fileURLToPath(import.meta.url)),
          "../..",
          `cli-${platform.key}/package.json`,
        ),
        "utf8",
      ),
    );
    assert.deepEqual(source.files, ["LPM CLI.app"]);
    assert.equal(manifestForRelease(source, "0.69.0", platform).version, "0.69.0");
  }
});

test("macOS release workflow provisions, notarizes, staples, and executes the bundle", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );
  const infoPlist = fs.readFileSync(path.join(repoRoot, "macos/LPMCLI-Info.plist"), "utf8");
  const localBuild = fs.readFileSync(
    path.join(repoRoot, "scripts/build-signed-macos.sh"),
    "utf8",
  );

  assert.match(infoPlist, /<key>LSMinimumSystemVersion<\/key>\s*<string>15\.0<\/string>/);
  assert.match(localBuild, /Entitlements:com\.apple\.application-identifier/);
  assert.match(localBuild, /EXPECTED_PROFILE_ACCESS_GROUP="\$EXPECTED_TEAM_ID\.\*"/);
  assert.match(releaseWorkflow, /Contents\/embedded\.provisionprofile/);
  assert.match(releaseWorkflow, /with-apple-service-retry\.sh stapler staple "\$APP_BUNDLE"/);
  assert.match(releaseWorkflow, /with-apple-service-retry\.sh stapler validate "\$APP_BUNDLE"/);
  assert.equal(
    [...releaseWorkflow.matchAll(/ditto -c -k --keepParent --norsrc/g)].length,
    2,
    "every public or notarization ZIP must exclude AppleDouble metadata",
  );
  assert.match(releaseWorkflow, /unzip -q "\$archive" -d "binaries\/\$\{platform\}" -x '\*\/\._\*'/);
  assert.match(releaseWorkflow, /LPM CLI\.app\/Contents\/MacOS\/lpm-rs/);
  assert.match(
    localBuild,
    /"\$APP_ASSEMBLER" "\$BINARY" "\$STAGING_DIR" "\$PROVISIONING_PROFILE"/,
  );
  assert.doesNotMatch(releaseWorkflow, /--entitlements "\$APPLE_CODESIGN_ENTITLEMENTS"\s*\\\s*--sign[^\n]+\s*\\\s*"\$\{MATRIX_BINARY\}"/);
});

test("macOS notarization preserves the provisioned app bundle during extraction", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );
  const archiveStart = releaseWorkflow.indexOf("- name: Archive signed macOS notarization inputs");
  const archiveEnd = releaseWorkflow.indexOf(
    "- name: Restore Keychain search list after signing (macOS)",
    archiveStart,
  );
  const extractStart = releaseWorkflow.indexOf("- name: Extract and verify signed macOS inputs");
  const extractEnd = releaseWorkflow.indexOf(
    "- name: Submit macOS artifacts for notarization once",
    extractStart,
  );

  assert.notEqual(archiveStart, -1, "missing macOS notarization archive step");
  assert.ok(archiveEnd > archiveStart, "missing step after macOS notarization archive");
  assert.notEqual(extractStart, -1, "missing macOS notarization extraction step");
  assert.ok(extractEnd > extractStart, "missing step after macOS notarization extraction");

  const archive = releaseWorkflow.slice(archiveStart, archiveEnd);
  const extract = releaseWorkflow.slice(extractStart, extractEnd);
  assert.match(
    archive,
    /ditto -c -k --keepParent --norsrc "\$APP_BUNDLE" "\$BUNDLE_NOTARY_ZIP"/,
    "the archive must retain the app bundle directory and provisioning profile",
  );
  assert.match(
    extract,
    /ditto -x -k "notarization-input\/\$\{MATRIX_BINARY\}-bundle-notary\.zip" \\\s*"\$\(dirname "\$APP_BUNDLE"\)"/,
  );
  assert.doesNotMatch(releaseWorkflow, /LEGACY_NOTARY_ZIP|-legacy-notary\.zip/);
});

test("macOS app bundles declare and package the LPM icon", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const infoPlist = fs.readFileSync(path.join(repoRoot, "macos/LPMCLI-Info.plist"), "utf8");
  const localBuild = fs.readFileSync(
    path.join(repoRoot, "scripts/build-signed-macos.sh"),
    "utf8",
  );
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );
  const appAssembler = fs.readFileSync(
    path.join(repoRoot, "scripts/assemble-macos-app.sh"),
    "utf8",
  );
  const iconGenerator = fs.readFileSync(
    path.join(repoRoot, "scripts/generate-macos-icon.sh"),
    "utf8",
  );
  const iconValidator = fs.readFileSync(
    path.join(repoRoot, "scripts/validate-macos-icon.sh"),
    "utf8",
  );
  const ciWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/ci.yml"),
    "utf8",
  );

  assert.match(
    infoPlist,
    /<key>CFBundleIconFile<\/key>\s*<string>LPMCLI\.icns<\/string>/,
  );
  assert.equal(
    fs.readFileSync(path.join(repoRoot, "macos/LPMCLI.icns")).subarray(0, 4).toString("ascii"),
    "icns",
  );
  assert.match(localBuild, /assemble-macos-app\.sh/);
  assert.match(releaseWorkflow, /scripts\/assemble-macos-app\.sh/);
  assert.match(ciWorkflow, /scripts\/assemble-macos-app\.sh/);
  assert.match(appAssembler, /Contents\/Resources\/LPMCLI\.icns/);
  assert.match(appAssembler, /validate-macos-icon\.sh/);
  assert.match(iconGenerator, /assets\/lpm-icon\.svg/);
  assert.match(iconGenerator, /iconutil --convert icns/);
  assert.match(iconValidator, /iconutil --convert iconset/);
  assert.match(iconValidator, /must contain exactly 10 icon representations/);
});

test("release workflow smoke-tests standalone macOS bundle installation on both architectures", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );

  assert.match(releaseWorkflow, /Smoke standalone installer on macOS \(arm64\)/);
  assert.match(releaseWorkflow, /Smoke standalone installer on macOS \(x64\)/);
  assert.match(releaseWorkflow, /\.lpm\/libexec\/LPM CLI\.app\/Contents\/MacOS\/lpm-rs/);
  assert.match(releaseWorkflow, /test -L "\$HOME\/.lpm\/bin\/lpm"/);
  assert.match(releaseWorkflow, /codesign --verify --strict --verbose=4/);
  assert.match(releaseWorkflow, /stapler validate/);
  assert.match(
    releaseWorkflow,
    /printf '\{"tag_name":"v%s","published_at":"%s"\}\\n' "\$version" "\$published_at"/,
    "the mocked release response must bind metadata to the requested tag",
  );

  const npmSmoke = fs.readFileSync(
    path.join(repoRoot, "npm/release/smoke-install.mjs"),
    "utf8",
  );
  assert.match(npmSmoke, /Contents", "CodeResources"/);
  assert.match(npmSmoke, /scripts\/ci\/with-apple-service-retry\.sh/);
  assert.match(npmSmoke, /runChecked\(APPLE_SERVICE_RETRY, \["stapler", "validate", appBundle\]\)/);
  assert.match(npmSmoke, /"\/usr\/sbin\/spctl"/);
});

test("macOS vault storage never delegates secret access to the security utility", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const keychainSource = ["keychain.rs", "macos_keychain.rs"]
    .map(file =>
      fs.readFileSync(path.join(repoRoot, "crates/lpm-vault/src", file), "utf8"),
    )
    .join("\n");

  assert.doesNotMatch(keychainSource, /Command::new\("security"\)/);
  assert.doesNotMatch(keychainSource, /\["-A"\]/);
});

test("Windows filesystem gate isolates file-count stress from lock timing tests", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/windows-filesystem-gate.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const regularStart = workflow.indexOf("      - name: Windows filesystem crate tests\n");
  const stressStart = workflow.indexOf("      - name: Windows extractor file-count stress tests\n");

  assert.notEqual(regularStart, -1, "missing regular Windows filesystem test step");
  assert.ok(stressStart > regularStart, "extractor stress tests must run after regular crate tests");
  const regularStep = workflow.slice(regularStart, stressStart);
  const stressStep = workflow.slice(stressStart);
  assert.match(
    regularStep,
    /not \(test\(extract_accepts_exact_max_file_count\) \|\s+test\(extract_rejects_more_than_max_file_count\)\)/,
  );
  assert.match(
    stressStep,
    /test\(extract_accepts_exact_max_file_count\) \|\s+test\(extract_rejects_more_than_max_file_count\)/,
  );
  assert.doesNotMatch(regularStep, /--run-ignored/);
  assert.match(stressStep, /--run-ignored only/);
  assert.match(stressStep, /--test-threads=1/);
});

test("Windows filesystem gate runs every lpm-runner and lpm-proxy unit test", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/windows-filesystem-gate.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const start = workflow.indexOf("      - name: Windows script runner and proxy crate tests\n");
  assert.notEqual(start, -1, "missing the lpm-runner and lpm-proxy unit test step");
  const end = workflow.indexOf("\n      - name: ", start + 1);
  const step = workflow.slice(start, end === -1 ? undefined : end);

  assert.match(step, /python scripts\/ci\/nextest-run\.py --locked -p lpm-runner -p lpm-proxy\b/);
  assert.doesNotMatch(step, /\s-E\s|--filterset|--skip|--run-ignored/);
});

test("release workflow grants write permissions only to jobs that use them", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const topLevelPermissions = releaseWorkflow.slice(
    releaseWorkflow.indexOf("\npermissions:\n"),
    releaseWorkflow.indexOf("\nenv:\n"),
  );
  const writePermissions = source =>
    [...source.matchAll(/^ {6}([a-z-]+): write(?:\s+#.*)?$/gm)].map(match => match[1]);

  assert.equal(topLevelPermissions, "\npermissions:\n  contents: read\n");

  const jobs = [
    ["release-metadata", "verify", []],
    ["verify", "verify-candidate-source", []],
    ["verify-candidate-source", "release-preflight", []],
    ["release-preflight", "verify-windows-filesystem", []],
    ["verify-windows-filesystem", "build", []],
    ["build", "sign-macos", []],
    ["sign-macos", "notarize-macos", []],
    ["notarize-macos", "build-windows", []],
    ["build-windows", "sign-windows", []],
    ["sign-windows", "pack-npm-packages", ["id-token"]],
    ["pack-npm-packages", "smoke-npm-packages", []],
    ["smoke-npm-packages", "smoke-windows-recovery", []],
    ["smoke-windows-recovery", "release", []],
    ["release", "smoke-standalone-installer", ["contents", "id-token", "attestations"]],
    ["smoke-standalone-installer", "seal-candidate", []],
    ["seal-candidate", "prepare-promotion", []],
    ["prepare-promotion", "stage-promotion-release", []],
    ["stage-promotion-release", "publish-promotion-platform", ["attestations", "id-token"]],
    ["publish-promotion-platform", "finalize-promotion-release", ["id-token"]],
    ["finalize-promotion-release", "publish-release", ["contents"]],
    ["publish-release", "publish-npm-platform", ["contents"]],
    ["publish-npm-platform", "publish-npm-wrapper", ["id-token"]],
    ["publish-npm-wrapper", "update-homebrew", ["id-token"]],
    ["update-homebrew", undefined, []],
  ];

  for (const [job, nextJob, expected] of jobs) {
    assert.deepEqual(
      writePermissions(releaseJobSource(releaseWorkflow, job, nextJob)),
      expected,
      `${job} has unexpected write permissions`,
    );
  }

  const windowsSigningJob = releaseJobSource(
    releaseWorkflow,
    "sign-windows",
    "pack-npm-packages",
  );
  assert.doesNotMatch(windowsSigningJob, /actions\/checkout|\bcargo\b|--version/);
});

test("npm publish workflow treats release tarballs as local filesystem paths", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );
  const publishSpecs = [...releaseWorkflow.matchAll(/npm publish "([^"]+)"/g)].map(
    match => match[1],
  );

  assert.deepEqual(publishSpecs, [
    "$packages/$tarball",
    "$packages/$tarball",
    "./npm-release-packages/$tarball",
    "./npm-release-packages/$TARBALL",
  ]);
});

test("OIDC publish jobs verify release archives before consuming them", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const jobSource = (job, nextJob) => {
    const start = releaseWorkflow.indexOf(`\n  ${job}:\n`);
    const end = releaseWorkflow.indexOf(`\n  ${nextJob}:\n`, start + 1);
    assert.notEqual(start, -1, `missing ${job} job`);
    assert.notEqual(end, -1, `missing ${nextJob} job after ${job}`);
    return releaseWorkflow.slice(start, end);
  };
  const platformJob = jobSource("publish-npm-platform", "publish-npm-wrapper");
  const wrapperJob = jobSource("publish-npm-wrapper", "update-homebrew");
  for (const [job, firstConsumer] of [
    [platformJob, "npm publish"],
    [wrapperJob, "npm install --prefix"],
  ]) {
    const verification = job.indexOf("node npm/release/verify-packages.mjs");
    const consumption = job.indexOf(firstConsumer);
    assert.notEqual(verification, -1, "release package verification is missing");
    assert.notEqual(consumption, -1, `release package consumer is missing: ${firstConsumer}`);
    assert.ok(verification < consumption, "release packages must be verified before consumption");
  }
});

test("immutable npm versions are accepted only after registry verification", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const jobSource = (job, nextJob) => {
    const start = releaseWorkflow.indexOf(`\n  ${job}:\n`);
    const end = releaseWorkflow.indexOf(`\n  ${nextJob}:\n`, start + 1);
    assert.notEqual(start, -1, `missing ${job} job`);
    assert.notEqual(end, -1, `missing ${nextJob} job after ${job}`);
    return releaseWorkflow.slice(start, end);
  };

  const platform = jobSource("publish-npm-platform", "publish-npm-wrapper");
  const wrapper = jobSource("publish-npm-wrapper", "update-homebrew");
  const assertImmutableBranch = (source, packageArgument, tarballArgument) => {
    const start = source.indexOf(
      'if grep -q "cannot publish over the previously published" /tmp/npm-publish.log; then',
    );
    assert.notEqual(start, -1, "missing immutable-version branch");
    const branchLength = source.slice(start).search(/\n\s+else\s*$/m);
    assert.notEqual(branchLength, -1, "missing immutable-version failure branch");
    const branch = source.slice(start, start + branchLength);
    assert.match(branch, /node npm\/release\/verify-published-package\.mjs/);
    assert.match(branch, /--manifest "\$MANIFEST"/);
    assert.ok(branch.includes(`--package ${packageArgument}`));
    assert.match(branch, /--tag "\$NPM_TAG"/);
    assert.match(branch, /--source-sha "\$EXPECTED_SOURCE_SHA"/);
    assert.match(branch, /--source-run-id "\$EXPECTED_SOURCE_RUN_ID"/);
    assert.ok(branch.includes(`--tarball ${tarballArgument}`));
  };
  assertImmutableBranch(platform, '"$package"', '"./npm-release-packages/$tarball"');
  assertImmutableBranch(wrapper, '"@lpm-registry/cli"', '"./npm-release-packages/$TARBALL"');
  assert.doesNotMatch(releaseWorkflow, /Already published — skipping/);
});

function assertNpmPublishRecoveryWorkflow(workflowSource) {
  const releaseWorkflow = workflowSource.replaceAll("\r\n", "\n");

  assert.match(releaseWorkflow, /^\s+- npm-publish-only$/m);
  assert.match(
    releaseWorkflow,
    /if \[ "\$GITHUB_REF" != "refs\/heads\/main" \]; then/,
  );
  const platformSource = releaseJobSource(
    releaseWorkflow,
    "publish-npm-platform",
    "publish-npm-wrapper",
  );
  const wrapperSource = releaseJobSource(
    releaseWorkflow,
    "publish-npm-wrapper",
    "update-homebrew",
  );
  for (const source of [platformSource, wrapperSource]) {
    assert.match(source, /inputs\.mode == 'npm-publish-only'/);
    assert.match(source, /node npm\/release\/validate-recovery-source\.mjs/);
    assert.match(source, /--purpose (?:npm-publish|"\$RECOVERY_PURPOSE")/);
    assert.match(source, /ARTIFACT_ID: \$\{\{ steps\.source\.outputs\.artifact_id \}\}/);
    assert.match(source, /ARTIFACT_DIGEST: \$\{\{ steps\.source\.outputs\.artifact_digest \}\}/);
    assert.match(source, /scripts\/ci\/download-verified-artifact\.sh/);
    assert.match(source, /GH_TOKEN: \$\{\{ github\.token \}\}/);
    assert.match(source, /test "\$ARTIFACT_VERSION" = "\$INPUT_VERSION"/);
  }
  assert.match(wrapperSource, /inputs\.mode == 'wrapper-only'/);
  assert.match(wrapperSource, /'wrapper-publish'/);
  assert.doesNotMatch(wrapperSource, /--wrapper-only/);
}

test("npm publish recovery reuses exact source-run artifacts for platforms and wrapper", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs.readFileSync(
    path.join(repoRoot, ".github/workflows/release.yml"),
    "utf8",
  );

  assertNpmPublishRecoveryWorkflow(releaseWorkflow);
});

test("npm publish recovery assertions accept Windows CRLF workflow files", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n")
    .replaceAll("\n", "\r\n");

  assertNpmPublishRecoveryWorkflow(releaseWorkflow);
});

test("Windows artifact recovery validates the source run before selecting its artifact ID", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const start = releaseWorkflow.indexOf("\n  smoke-windows-recovery:\n");
  const end = releaseWorkflow.indexOf("\n  release:\n", start + 1);

  assert.notEqual(start, -1, "missing Windows recovery job");
  assert.notEqual(end, -1, "missing release job after Windows recovery");
  const recovery = releaseWorkflow.slice(start, end);
  assert.match(recovery, /node npm\/release\/validate-recovery-source\.mjs/);
  assert.match(recovery, /--purpose windows-smoke/);
  assert.match(recovery, /ARTIFACT_ID: \$\{\{ steps\.source\.outputs\.artifact_id \}\}/);
  assert.match(recovery, /ARTIFACT_DIGEST: \$\{\{ steps\.source\.outputs\.artifact_digest \}\}/);
  assert.match(recovery, /scripts\/ci\/download-verified-artifact\.sh/);
  assert.match(recovery, /shell: bash/);
});

test("all npm release paths share bounded published-wrapper verification with job headroom", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  for (const [job, nextJob] of [
    ["publish-npm-wrapper", "update-homebrew"],
    ["publish-promotion-platform", "finalize-promotion-release"],
  ]) {
    const source = releaseJobSource(workflow, job, nextJob);
    assert.match(source, /bash scripts\/ci\/verify-published-wrapper\.sh "\$VERSION"/);
    assert.ok(releaseJobTimeout(workflow, job, nextJob) >= 25);
  }
});

test("Windows npm invocation runs npm CLI through Node without a command shell", () => {
  const nodeExecutable = path.join(os.tmpdir(), "node-fixture", "node.exe");

  assert.deepEqual(npmInvocation({ platform: "win32", nodeExecutable }), {
    command: nodeExecutable,
    argsPrefix: [
      path.join(path.dirname(nodeExecutable), "node_modules", "npm", "bin", "npm-cli.js"),
    ],
  });
});

test(
  "Windows npm invocation executes the installed npm CLI",
  { skip: process.platform !== "win32" },
  () => {
    const invocation = npmInvocation();
    const result = spawnSync(invocation.command, [...invocation.argsPrefix, "--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });

    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout.trim(), /^\d+\.\d+\.\d+/);
  },
);

test("Windows command shims use structured cmd arguments without escaped quotes", () => {
  const command = path.join("C:\\", "release smoke ü", "lpm.cmd");

  assert.deepEqual(windowsCommandInvocation(command, ["--version"]), {
    command: "cmd.exe",
    args: ["/D", "/V:OFF", "/S", "/C", "call", command, "--version"],
  });
});

test("Windows command shims refuse arguments that cmd.exe would reinterpret", () => {
  const command = path.join("C:\\", "release smoke", "lpm.cmd");
  for (const unsafe of ["a&b", "a|b", "a<b", "a>b", "a^b", "%PATH%", 'a"b', "a\nb", "a\rb", "a=b", "a,b", "a;b"]) {
    assert.throws(
      () => windowsCommandInvocation(path.join("C:\\", unsafe, "lpm.cmd"), ["--version"]),
      /cmd\.exe/,
    );
    assert.throws(() => windowsCommandInvocation(command, [unsafe]), /cmd\.exe/);
  }
});

test(
  "Windows command invocation executes an npm-generated shim in a path with spaces and Unicode",
  { skip: process.platform !== "win32" },
  t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "lpm command smoke ü-"));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const packageDirectory = path.join(directory, "fixture package");
    const binDirectory = path.join(packageDirectory, "bin");
    const installPrefix = path.join(directory, "install prefix");
    fs.mkdirSync(binDirectory, { recursive: true });
    fs.writeFileSync(
      path.join(packageDirectory, "package.json"),
      `${JSON.stringify({
        name: "lpm-command-shim-fixture",
        version: "1.0.0",
        bin: { "lpm-command-shim-fixture": "bin/cli.js" },
      })}\n`,
    );
    fs.writeFileSync(
      path.join(binDirectory, "cli.js"),
      '#!/usr/bin/env node\nconsole.log(process.argv[2] === "--version" ? "lpm 0.69.0" : "unexpected args");\n',
    );

    const npm = npmInvocation();
    const install = spawnSync(
      npm.command,
      [
        ...npm.argsPrefix,
        "install",
        "--prefix",
        installPrefix,
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
        "--no-package-lock",
        "--no-save",
        packageDirectory,
      ],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    assert.ifError(install.error);
    assert.equal(install.status, 0, install.stderr);

    const command = path.join(
      installPrefix,
      "node_modules",
      ".bin",
      "lpm-command-shim-fixture.cmd",
    );
    const invocation = windowsCommandInvocation(command, ["--version"]);
    const result = spawnSync(invocation.command, invocation.args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });

    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), "lpm 0.69.0");
  },
);

test("wrapper release manifest pins every platform package and keeps the lifecycle contract", () => {
  const source = {
    name: "@lpm-registry/cli",
    version: "0.1.0",
    bin: { lpm: "bin/lpm", lpx: "bin/lpx" },
    files: ["bin", "scripts", "README.md"],
    scripts: { postinstall: "node scripts/install-binary.js" },
    optionalDependencies: {},
  };

  const manifest = manifestForRelease(source, "0.69.0");

  assert.equal(manifest.version, "0.69.0");
  assert.equal(manifest.dependencies, undefined);
  assert.equal(manifest.scripts.postinstall, "node scripts/install-binary.js");
  assert.deepEqual(
    manifest.optionalDependencies,
    Object.fromEntries(
      PLATFORM_PACKAGES.map(platform => [platform.packageName, "0.69.0"]),
    ),
  );
});

test("wrapper release manifest rejects install-time dependency and script drift", () => {
  const valid = {
    name: "@lpm-registry/cli",
    version: "0.1.0",
    bin: { lpm: "bin/lpm", lpx: "bin/lpx" },
    files: ["bin", "scripts"],
    scripts: { postinstall: "node scripts/install-binary.js" },
    optionalDependencies: {},
  };

  assert.throws(
    () => manifestForRelease({ ...valid, dependencies: { kleur: "1.0.0" } }, "0.69.0"),
    /must not publish runtime dependencies/,
  );
  assert.throws(
    () =>
      manifestForRelease(
        { ...valid, scripts: { ...valid.scripts, preinstall: "node preinstall.js" } },
        "0.69.0",
      ),
    /must not publish preinstall\/install lifecycle scripts/,
  );
});

test("platform release manifest must match its declared operating system and architecture", () => {
  const platform = PLATFORM_PACKAGES.find(entry => entry.key === "win32-x64");
  const source = {
    name: platform.packageName,
    version: "0.1.0",
    os: ["win32"],
    cpu: ["x64"],
    files: ["lpm.exe", "lpm-sandbox-helper.exe"],
  };

  assert.equal(manifestForRelease(source, "0.69.0", platform).version, "0.69.0");
  assert.throws(
    () => manifestForRelease({ ...source, os: ["linux"] }, "0.69.0", platform),
    /operating-system contract/,
  );
});

test("every platform package ships each release binary once", () => {
  for (const platform of PLATFORM_PACKAGES) {
    const artifacts = platform.binaries.map(entry => entry.artifact);
    assert.deepEqual(artifacts, [...new Set(artifacts)], platform.packageName);
  }
});

test("packed-file inventory expands declared directories without allowing traversal", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-files-"));
  fs.mkdirSync(path.join(root, "bin"));
  fs.writeFileSync(path.join(root, "bin", "lpm"), "binary");
  fs.writeFileSync(path.join(root, "README.md"), "readme");
  fs.writeFileSync(path.join(root, "package.json"), "{}");

  assert.deepEqual(expectedPackedFiles(root, { files: ["bin", "README.md"] }), [
    "README.md",
    "bin/lpm",
    "package.json",
  ]);
  assert.throws(
    () => expectedPackedFiles(root, { files: ["../secret"] }),
    /unsafe package file path/,
  );
});

test("packed-file inventory rejects paths that require PAX metadata", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-pax-path-"));
  const longName = "x".repeat(101);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, longName), "long path");
  fs.writeFileSync(path.join(root, "package.json"), "{}");

  assert.throws(
    () => expectedPackedFiles(root, { files: [longName] }),
    /requires unsupported PAX metadata/,
  );
});

test("packed-file inventory accepts paths that fit the USTAR prefix field", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-ustar-prefix-"));
  const directory = "a".repeat(80);
  const file = "b".repeat(30);
  const relative = `${directory}/${file}`;
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, directory));
  fs.writeFileSync(path.join(root, relative), "prefixed path");
  fs.writeFileSync(path.join(root, "package.json"), "{}");

  assert.deepEqual(expectedPackedFiles(root, { files: [relative] }), [relative, "package.json"]);
});

test("runtime platform selection distinguishes glibc and musl", () => {
  assert.equal(runtimePlatformKey("linux", "x64", "glibc"), "linux-x64");
  assert.equal(runtimePlatformKey("linux", "x64", "musl"), "linux-x64-musl");
  assert.equal(runtimePlatformKey("win32", "x64"), "win32-x64");
});

test("CLI version verification requires an exact final version token", () => {
  assert.equal(assertCliVersion("lpm 0.69.0\n", "0.69.0"), "0.69.0");
  assert.throws(() => assertCliVersion("lpm 0.69.01\n", "0.69.0"), /expected 0.69.0/);
  assert.throws(() => assertCliVersion("", "0.69.0"), /reported no version/);
});

test("release packaging emits one hash-bound tarball for every published package", t => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const binaries = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-binaries-"));
  const output = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-output-parent-"));
  fs.rmdirSync(output);
  t.after(() => {
    fs.rmSync(binaries, { recursive: true, force: true });
    fs.rmSync(output, { recursive: true, force: true });
  });

  for (const platform of PLATFORM_PACKAGES) {
    stagePlatformFixture(binaries, platform);
  }

  const manifest = prepareReleasePackages({
    repoRoot,
    binariesDir: binaries,
    outputDir: output,
    version: "0.69.0",
  });

  assert.equal(manifest.packages.length, PLATFORM_PACKAGES.length + 1);
  for (const pkg of manifest.packages) {
    assert.match(pkg.sha256, /^[0-9a-f]{64}$/);
    assert.equal(fs.existsSync(path.join(output, pkg.tarball)), true);
    assert.equal(pkg.version, "0.69.0");
  }
  assert.equal(fs.existsSync(path.join(output, ".staging")), false);
});

test("release packaging rejects a symlinked output directory", t => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const outputTarget = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-output-target-"));
  const outputLink = path.join(os.tmpdir(), `lpm-release-output-link-${process.pid}-${Date.now()}`);
  fs.symlinkSync(outputTarget, outputLink, process.platform === "win32" ? "junction" : undefined);
  t.after(() => {
    fs.rmSync(outputLink, { recursive: true, force: true });
    fs.rmSync(outputTarget, { recursive: true, force: true });
  });

  assert.throws(
    () =>
      prepareReleasePackages({
        repoRoot,
        outputDir: outputLink,
        version: "0.69.0",
        wrapperOnly: true,
      }),
    /must not be a symbolic link/,
  );
});

test("release packaging rejects AppleDouble files in an npm app bundle", t => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const binaries = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-release-appledouble-"));
  const output = path.join(os.tmpdir(), `lpm-release-output-${process.pid}-${Date.now()}`);
  t.after(() => {
    fs.rmSync(binaries, { recursive: true, force: true });
    fs.rmSync(output, { recursive: true, force: true });
  });

  for (const platform of PLATFORM_PACKAGES) {
    stagePlatformFixture(binaries, platform);
  }
  fs.writeFileSync(
    path.join(binaries, "darwin-arm64/LPM CLI.app/Contents/MacOS/._lpm-rs"),
    "AppleDouble metadata",
  );

  assert.throws(
    () =>
      prepareReleasePackages({
        repoRoot,
        binariesDir: binaries,
        outputDir: output,
        version: "0.69.0",
      }),
    /file inventory drifted[\s\S]*\._lpm-rs/,
  );
});

test(
  "packed wrapper and Linux platform tarballs install and execute without registry access",
  { skip: process.platform !== "linux" || process.arch !== "x64" },
  t => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    const binaries = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-smoke-binaries-"));
    const output = path.join(os.tmpdir(), `lpm-smoke-packages-${process.pid}-${Date.now()}`);
    t.after(() => {
      fs.rmSync(binaries, { recursive: true, force: true });
      fs.rmSync(output, { recursive: true, force: true });
    });

    for (const platform of PLATFORM_PACKAGES) {
      stagePlatformFixture(binaries, platform);
    }
    const linuxBinary = path.join(binaries, "lpm-linux-x64");
    fs.writeFileSync(
      linuxBinary,
      '#!/bin/sh\ncase "$1" in --version) echo "lpm 0.69.0" ;; --help) exit 0 ;; *) exit 0 ;; esac\n',
    );
    fs.chmodSync(linuxBinary, 0o755);

    prepareReleasePackages({
      repoRoot,
      binariesDir: binaries,
      outputDir: output,
      version: "0.69.0",
    });
    const result = smokeInstall({
      tarballsDir: output,
      expectedPlatform: "linux-x64",
      expectedVersion: "0.69.0",
    });

    assert.equal(result.platform, "linux-x64");
    assert.equal(result.version, "0.69.0");
  },
);

function stagePlatformFixture(binaries, platform) {
  if (platform.bundleSource) {
    for (const entry of platform.bundleFiles) {
      const artifact = path.join(
        binaries,
        platform.bundleSource,
        path.relative("LPM CLI.app", entry.path),
      );
      fs.mkdirSync(path.dirname(artifact), { recursive: true });
      fs.writeFileSync(artifact, `fixture:${entry.path}\n`);
      fs.chmodSync(artifact, entry.mode);
    }
    return;
  }

  for (const mapping of platform.binaries) {
    const artifact = path.join(binaries, mapping.artifact);
    fs.mkdirSync(path.dirname(artifact), { recursive: true });
    if (!fs.existsSync(artifact)) fs.writeFileSync(artifact, `fixture:${mapping.artifact}\n`);
  }
}


test("release note jobs check out repository files before generating notes", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8");
  const jobs = workflow.split(/^  (?=[a-z][a-z-]+:\s*$)/m);
  const noteJobs = jobs.filter(job => job.includes("cat npm/release/upgrade-recovery.md"));
  assert.equal(noteJobs.length, 2);
  for (const job of noteJobs) {
    const checkout = job.indexOf("uses: actions/checkout@");
    const notes = job.indexOf("cat npm/release/upgrade-recovery.md");
    assert.ok(checkout >= 0 && checkout < notes, `${job.split("\n")[0]} must check out the notes source`);
  }
});

test("stable and nightly release notes include verified macOS bootstrap recovery", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8");
  assert.equal(workflow.split('cat npm/release/upgrade-recovery.md >> "$RUNNER_TEMP/release-notes.md"').length - 1, 2);
  const notes = fs.readFileSync(path.join(repoRoot, "npm/release/upgrade-recovery.md"), "utf8");
  assert.match(notes, /0\.76\.5/);
  assert.match(notes, /https:\/\/cli\.lpm\.dev\/install \| sh/);
  assert.match(notes, /LPM_INSTALL_CHANNEL=nightly sh/);
  assert.doesNotMatch(notes, /LPM_INSTALL_INSECURE=1/);
});

test(
  "assemble-macos-app stamps CFBundleShortVersionString and CFBundleVersion into Info.plist",
  { skip: process.platform !== "darwin" },
  () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
    const assembler = path.join(repoRoot, "scripts/assemble-macos-app.sh");
    const cargoToml = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
    const workspaceVersionMatch = cargoToml.match(/\[workspace\.package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
    assert.ok(workspaceVersionMatch, "Cargo.toml must declare [workspace.package] version");
    const workspaceVersion = workspaceVersionMatch[1];

    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-assemble-version-"));
    try {
      const dummyExec = path.join(tempRoot, "lpm-rs");
      const dummyProfile = path.join(tempRoot, "test.provisionprofile");
      fs.writeFileSync(dummyExec, "#!/bin/sh\necho lpm\n");
      fs.chmodSync(dummyExec, 0o755);
      fs.writeFileSync(dummyProfile, "fixture-profile");

      const defaultApp = path.join(tempRoot, "Default.app");
      const defaultRes = spawnSync(assembler, [dummyExec, defaultApp, dummyProfile], {
        encoding: "utf8",
      });
      assert.equal(defaultRes.status, 0, defaultRes.stderr);
      const defaultPlist = path.join(defaultApp, "Contents/Info.plist");
      const shortDefault = spawnSync(
        "/usr/libexec/PlistBuddy",
        ["-c", "Print :CFBundleShortVersionString", defaultPlist],
        { encoding: "utf8" },
      );
      const bundleDefault = spawnSync(
        "/usr/libexec/PlistBuddy",
        ["-c", "Print :CFBundleVersion", defaultPlist],
        { encoding: "utf8" },
      );
      assert.equal(shortDefault.status, 0, shortDefault.stderr);
      assert.equal(bundleDefault.status, 0, bundleDefault.stderr);
      assert.equal(shortDefault.stdout.trim(), workspaceVersion);
      assert.equal(bundleDefault.stdout.trim(), workspaceVersion.split(/[-+]/, 1)[0]);

      const nightlyVersion = "0.91.0-nightly.20261217.1.abcdef0";
      const nightlyApp = path.join(tempRoot, "Nightly.app");
      const nightlyRes = spawnSync(
        assembler,
        [dummyExec, nightlyApp, dummyProfile, nightlyVersion],
        { encoding: "utf8" },
      );
      assert.equal(nightlyRes.status, 0, nightlyRes.stderr);
      const nightlyPlist = path.join(nightlyApp, "Contents/Info.plist");
      const shortNightly = spawnSync(
        "/usr/libexec/PlistBuddy",
        ["-c", "Print :CFBundleShortVersionString", nightlyPlist],
        { encoding: "utf8" },
      );
      const bundleNightly = spawnSync(
        "/usr/libexec/PlistBuddy",
        ["-c", "Print :CFBundleVersion", nightlyPlist],
        { encoding: "utf8" },
      );
      assert.equal(shortNightly.status, 0, shortNightly.stderr);
      assert.equal(bundleNightly.status, 0, bundleNightly.stderr);
      assert.equal(shortNightly.stdout.trim(), nightlyVersion);
      assert.equal(bundleNightly.stdout.trim(), "0.91.0");

      const invalidApp = path.join(tempRoot, "Invalid.app");
      const invalidRes = spawnSync(
        assembler,
        [dummyExec, invalidApp, dummyProfile, "not-a-version"],
        { encoding: "utf8" },
      );
      assert.notEqual(invalidRes.status, 0, "invalid version must be rejected");
    } finally {
      fs.rmSync(tempRoot, { recursive: true, force: true });
    }
  },
);

test("macOS release signing and install channels verify signed bundle version metadata", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const releaseWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const ciWorkflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const smokeInstall = fs
    .readFileSync(path.join(repoRoot, "npm/release/smoke-install.mjs"), "utf8")
    .replaceAll("\r\n", "\n");
  const localBuild = fs
    .readFileSync(path.join(repoRoot, "scripts/build-signed-macos.sh"), "utf8")
    .replaceAll("\r\n", "\n");

  const signStart = releaseWorkflow.indexOf("- name: Sign app bundle (macOS)");
  const signEnd = releaseWorkflow.indexOf("- name: Archive signed macOS notarization inputs", signStart);
  assert.ok(signStart >= 0 && signEnd > signStart);
  const signStep = releaseWorkflow.slice(signStart, signEnd);
  assert.match(signStep, /RELEASE_VERSION:\s*\$\{\{\s*needs\.release-metadata\.outputs\.version\s*\}\}/);
  assert.match(signStep, /assemble-macos-app\.sh[\s\S]*"\$RELEASE_VERSION"/);
  assert.match(signStep, /CFBundleShortVersionString/);
  assert.match(signStep, /CFBundleVersion/);

  const execStart = releaseWorkflow.indexOf("- name: Execute notarized app bundle");
  const execEnd = releaseWorkflow.indexOf("\n  build-windows:\n", execStart);
  assert.ok(execStart >= 0 && execEnd > execStart);
  const execStep = releaseWorkflow.slice(execStart, execEnd);
  assert.match(execStep, /CFBundleShortVersionString/);
  assert.match(execStep, /CFBundleVersion/);

  const installStart = releaseWorkflow.indexOf('app="$HOME/.lpm/libexec/LPM CLI.app"');
  const installEnd = releaseWorkflow.indexOf("- name: Restore developer tools", installStart);
  assert.ok(installStart >= 0 && installEnd > installStart);
  const installStep = releaseWorkflow.slice(installStart, installEnd);
  assert.match(installStep, /CFBundleShortVersionString/);
  assert.match(installStep, /CFBundleVersion/);

  assert.match(smokeInstall, /CFBundleShortVersionString/);
  assert.match(smokeInstall, /CFBundleVersion/);
  assert.match(ciWorkflow, /CFBundleShortVersionString/);
  assert.match(localBuild, /CFBundleShortVersionString/);
});
