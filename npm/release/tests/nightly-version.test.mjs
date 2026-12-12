import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { nightlyVersion, workspaceStableVersion } from "../nightly-version.mjs";

test("nightly version advances the workspace minor and embeds reproducible run identity", () => {
  assert.equal(
    nightlyVersion({
      stableVersion: "0.70.0",
      date: "20260728",
      runNumber: "42",
      commitSha: "D82CEEA4B9235B973AA25BD8653909646F9F45AF",
    }),
    "0.71.0-nightly.20260728.42.d82ceea",
  );
});

test("nightly version resets patch after a stable patch release", () => {
  assert.equal(
    nightlyVersion({
      stableVersion: "2.9.7",
      date: "20261201",
      runNumber: 9001,
      commitSha: "1234567890abcdef",
    }),
    "2.10.0-nightly.20261201.9001.1234567",
  );
});

test("nightly version keeps an all-numeric leading-zero SHA semver-valid", () => {
  assert.equal(
    nightlyVersion({
      stableVersion: "0.70.0",
      date: "20260728",
      runNumber: "42",
      commitSha: "0123456789abcdef",
    }),
    "0.71.0-nightly.20260728.42.g0123456",
  );
});

test("nightly version rejects malformed inputs", () => {
  const valid = {
    stableVersion: "0.70.0",
    date: "20260728",
    runNumber: "42",
    commitSha: "d82ceea4",
  };
  for (const override of [
    { stableVersion: "0.70.0-rc.1" },
    { date: "20260230" },
    { date: "2026728" },
    { runNumber: "0" },
    { runNumber: "04" },
    { commitSha: "not-a-sha" },
  ]) {
    assert.throws(() => nightlyVersion({ ...valid, ...override }));
  }
});

test("workspace stable version comes from Cargo workspace metadata", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  assert.match(workspaceStableVersion(repoRoot), /^\d+\.\d+\.\d+$/);
});

test("nightly publishing is changed-only beside candidate-based stable routing", () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
  const read = (relative) => fs.readFileSync(path.join(repoRoot, relative), "utf8").replaceAll("\r\n", "\n");
  const workflow = read(".github/workflows/release.yml");
  const schedule = read(".github/workflows/nightly-schedule.yml");

  assert.doesNotMatch(workflow, /^\s+schedule:\s*$/m, "nightly-schedule.yml starts nightlies; release.yml has no cron");
  assert.match(schedule, /^  schedule:\n    - cron: "\d+ \*\/2 \* \* \*"$/m);
  assert.doesNotMatch(workflow, /^\s+tags:\s*$/m);
  assert.match(workflow, /^\s+- candidate$/m);
  assert.match(workflow, /^\s+- promote$/m);
  assert.match(workflow, /^\s+channel:\s*$/m);
  assert.match(workflow, /should_release: \$\{\{ steps\.metadata\.outputs\.should_release \}\}/);
  assert.match(workflow, /node npm\/release\/nightly-release-state\.mjs/);
  assert.match(workflow, /group: release-\$\{\{ inputs\.channel == 'nightly' && 'nightly' \|\|/);
  assert.doesNotMatch(workflow, /"\$GITHUB_EVENT_NAME" = "schedule"/, "every nightly full run checks whether main moved");
  assert.match(workflow, /LPM_BUILD_VERSION: \$\{\{ needs\.release-metadata\.outputs\.version \}\}/);
  assert.ok((workflow.match(/--provenance --access public/g) ?? []).length >= 4);
  assert.match(workflow, /prerelease: \$\{\{ needs\.release-metadata\.outputs\.prerelease \}\}/);
  assert.match(workflow, /draft: true/);
  assert.match(workflow, /make_latest: false/);
  assert.match(
    workflow,
    /MAKE_LATEST: \$\{\{ needs\.release-metadata\.outputs\.channel == 'stable' \}\}/,
  );
  assert.match(
    workflow,
    /needs\.release-metadata\.outputs\.mode == 'promote'.*needs\.finalize-promotion-release\.result == 'success'/s,
  );
});
