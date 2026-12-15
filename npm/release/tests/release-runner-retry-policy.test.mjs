import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const RETRY_WORKFLOW = ".github/workflows/release-runner-retry.yml";
const RETRY_SCRIPT = "scripts/ci/release-runner-retry.py";

function read(relative) {
  return fs.readFileSync(path.join(repoRoot, relative), "utf8").replaceAll("\r\n", "\n");
}

function jobsOf(workflow) {
  const jobs = workflow.slice(workflow.indexOf("\njobs:\n"));
  const headers = [...jobs.matchAll(/^  ([A-Za-z0-9_-]+):\n/gm)];
  return headers.map((header, index) => [
    header[1],
    jobs.slice(header.index, headers[index + 1]?.index ?? jobs.length),
  ]);
}

function retryJob() {
  const jobs = jobsOf(read(RETRY_WORKFLOW));
  assert.deepEqual(jobs.map(([name]) => name), ["retry"]);
  return jobs[0][1];
}

test("the runner retry watches only failed Release runs on main, one watch per run", () => {
  const workflow = read(RETRY_WORKFLOW);
  assert.match(
    workflow,
    /^on:\n  workflow_run:\n    workflows: \[Release\]\n    branches: \[main\]\n    types: \[completed\]\n  workflow_dispatch:\n    inputs:\n      run_id:\n/m,
  );
  assert.match(
    workflow,
    /^concurrency:\n  group: release-runner-retry-\$\{\{ github\.event\.workflow_run\.id \|\| inputs\.run_id \}\}\n  cancel-in-progress: false$/m,
    "a second trigger for the same run must wait for the first watch, not replace it",
  );
  const condition = retryJob().match(/^    if: >-\n((?:      .*\n)+)/m)?.[1].replace(/\s+/g, " ").trim();
  assert.equal(
    condition,
    "github.repository == 'lpm-dev/rust-client' && github.ref == 'refs/heads/main' && " +
      "(github.event_name == 'workflow_dispatch' || (github.event.workflow_run.conclusion == 'failure' && " +
      "github.event.workflow_run.head_branch == 'main' && " +
      "github.event.workflow_run.head_repository.full_name == github.repository))",
  );
  const script = read(RETRY_SCRIPT);
  assert.match(script, /^RELEASE_WORKFLOW = '\.github\/workflows\/release\.yml'$/m);
  const metadataName = new Map(jobsOf(read(".github/workflows/release.yml")))
    .get("release-metadata")
    ?.match(/^    name: (.*)$/m)?.[1];
  assert.equal(
    script.match(/^METADATA_JOB = '(.*)'$/m)?.[1],
    metadataName,
    "the retry decides whether a newer nightly builds by the name of release.yml's metadata job",
  );
  assert.match(script, /if run\.get\('head_branch'\) != 'main':/, "a dispatched watch must refuse runs off main too");
});

test("the runner retry's token can rerun runs and start its own workflow, and write nothing else", () => {
  const workflow = read(RETRY_WORKFLOW);
  const job = retryJob();
  assert.match(workflow, /^permissions: \{\}$/m);
  assert.match(job, /^    permissions:\n      actions: write\n      checks: read\n      contents: read\n    steps:/m);
  assert.match(job, /^          sparse-checkout: scripts\/ci\n          persist-credentials: false$/m,
    "the token that can rerun release runs must not be left in .git/config");
  assert.match(
    job,
    /^        run: python3 scripts\/ci\/release-runner-retry\.py --run-id "\$RUN_ID" --deadline-minutes 330$/m,
  );
  const timeout = Number(job.match(/^    timeout-minutes: (\d+)$/m)?.[1]);
  assert.ok(timeout > 330 && timeout <= 360, "the watch hands off before GitHub's 6-hour job limit stops it");

  const writes = [...read(RETRY_SCRIPT).matchAll(/self\.api\('(POST|PUT|PATCH|DELETE)', ([^,)]+)/g)].map(
    ([, method, target]) => `${method} ${target.trim()}`,
  );
  assert.deepEqual(writes.sort(), [
    "POST f'repos/{{repo}}/actions/runs/{self.run_id}/rerun-failed-jobs'",
    "POST f'repos/{{repo}}/actions/workflows/{RETRY_WORKFLOW}/dispatches'",
  ]);
  assert.match(read(RETRY_SCRIPT), /^RETRY_WORKFLOW = 'release-runner-retry\.yml'$/m);
});

test("only the runner retry reruns runs automatically", () => {
  const filesIn = (directory) =>
    fs
      .readdirSync(path.join(repoRoot, directory), { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => `${directory}/${entry.name}`);
  const sources = [...filesIn(".github/workflows"), ...filesIn("scripts/ci")];
  const rerunners = sources.filter((file) => /rerun-failed-jobs|\/rerun\b|gh run rerun/.test(read(file)));
  assert.deepEqual(rerunners, [RETRY_SCRIPT]);
});

test("a release matrix leg GitHub finds no runner for can't cancel the legs that started", () => {
  const release = read(".github/workflows/release.yml");
  const called = [...new Set([...release.matchAll(/^    uses: \.\/(\.github\/workflows\/[\w.-]+\.yml)$/gm)].map(([, file]) => file))];
  assert.ok(called.length >= 4, "the workflows release.yml calls were not found");
  const matrices = [".github/workflows/release.yml", ...called].flatMap((file) =>
    jobsOf(read(file))
      .filter(([, job]) => /^    strategy:\n/m.test(job))
      .map(([name, job]) => [`${file}: ${name}`, job]),
  );
  assert.ok(matrices.length >= 6, "release.yml's matrix jobs were not found");
  for (const [name, job] of matrices) {
    assert.match(job, /^    strategy:\n      fail-fast: false\n/m, `${name} must not cancel its other legs`);
  }
});

test("release runs are titled so the runner retry can tell nightly builds from other runs", () => {
  const runName = read(".github/workflows/release.yml").match(/^run-name: (.*)$/m)?.[1];
  assert.equal(
    runName,
    "Release ${{ format('{0} {1}{2}', inputs.channel, inputs.mode, inputs.version && format(' {0}', inputs.version) || '') }}",
  );
  const pattern = read(RETRY_SCRIPT).match(/^NIGHTLY_TITLE = re\.compile\(r'(.*)'\)$/m)?.[1];
  assert.equal(pattern, "^Release nightly full\\b");
  const nightlyTitle = new RegExp(pattern);
  assert.match("Release nightly full", nightlyTitle);
  assert.equal(
    read("npm/release/nightly-schedule.mjs").match(/^const NIGHTLY_TITLE = (\/.*\/);$/m)?.[1],
    `/${pattern}/`,
    "the nightly schedule and the runner retry must recognise the same runs",
  );
  for (const title of [
    "Release stable candidate 0.91.0",
    "Release stable promote 0.91.0",
    "Release nightly npm-publish-only 0.91.0-nightly.20261212.306.dbf807b",
    "Release nightly fuller",
  ]) {
    assert.doesNotMatch(title, nightlyTitle);
  }
});

function stepsOf(job) {
  const start = job.indexOf("\n    steps:\n");
  return start === -1 ? [] : job.slice(start).split("\n      - ").slice(1);
}

test("every job that publishes a nightly first refuses when a later run's nightly is out", () => {
  const jobs = new Map(jobsOf(read(".github/workflows/release.yml")));
  const guarded = {
    "publish-release": {
      condition: "needs.release-metadata.outputs.channel == 'nightly'",
      publishes: /gh api --method PATCH "repos\/\$\{GITHUB_REPOSITORY\}\/releases\/\$\{release_id\}"/,
    },
    "publish-npm-platform": {
      condition: "needs.release-metadata.outputs.channel == 'nightly' && needs.release-metadata.outputs.mode == 'full'",
      publishes: /npm publish /,
    },
    "publish-npm-wrapper": {
      condition: "needs.release-metadata.outputs.channel == 'nightly' && needs.release-metadata.outputs.mode == 'full'",
      publishes: /npm publish /,
    },
  };
  for (const [name, { condition, publishes }] of Object.entries(guarded)) {
    const steps = stepsOf(jobs.get(name) ?? "");
    const guard = steps.findIndex((step) => step.startsWith("name: Require no newer nightly to be published\n"));
    const publish = steps.findIndex((step) => publishes.test(step));
    assert.ok(guard !== -1, `${name} has no newest-nightly guard`);
    assert.ok(publish !== -1, `${name}'s publishing step was not found`);
    assert.ok(guard < publish, `${name} must check before it publishes`);
    assert.match(steps[guard], new RegExp(`^        if: ${condition.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "m"));
    assert.match(
      steps[guard],
      /^        run: node npm\/release\/require-newest-nightly\.mjs --repository "\$GITHUB_REPOSITORY" --version "\$VERSION"$/m,
    );
    if (name === "publish-release") {
      const checkout = steps.findIndex((step) => step.startsWith("uses: actions/checkout@"));
      assert.ok(checkout !== -1 && checkout < guard, "publish-release must check out the guard before running it");
      assert.match(steps[checkout], /^          persist-credentials: false$/m);
    }
  }
});

test("a rerun repeats no job that already did its work, except the read-only immutability check", () => {
  // Rerunning failed jobs also reruns every job that depends on them. A job
  // that waits only for success of its needs was skipped and runs for the
  // first time; one that runs whatever a need's result ran already and runs
  // again.
  const conditionOf = (job) =>
    (job.match(/^    if: (>-\n(?:      .*\n)+|.*\n)/m)?.[1] ?? "").replace(/^>-\n/, "").replace(/\s+/g, " ").trim();
  const needsOf = (job) => {
    const list = job.match(/^    needs:\n((?:      - .*\n)+)/m)?.[1];
    if (list) return list.trim().split("\n").map((line) => line.trim().slice(2));
    const single = job.match(/^    needs: (\S+)$/m)?.[1];
    return single ? [single] : [];
  };
  const runsWhatever = {};
  for (const [name, job] of jobsOf(read(".github/workflows/release.yml"))) {
    const condition = conditionOf(job);
    if (!/always\(\)|!cancelled\(\)/.test(condition)) continue;
    // release-metadata runs first and alone; when it fails, nothing ran.
    const loose = needsOf(job).filter(
      (need) => need !== "release-metadata" && !condition.includes(`needs.${need}.result == 'success'`),
    );
    if (loose.length > 0) runsWhatever[name] = loose;
  }
  assert.deepEqual(runsWhatever, {
    // Both come before finalize-promotion-release, whose success it requires.
    "update-homebrew": ["prepare-promotion", "stage-promotion-release"],
    "require-immutable-release": ["update-homebrew"],
  });
  const check = new Map(jobsOf(read(".github/workflows/release.yml"))).get("require-immutable-release");
  assert.match(check, /^    permissions:\n      contents: read\n/m, "the check a rerun can repeat must stay read-only");
});

test("the nightly starts only from nightly-schedule.yml, which can start a nightly and its retry and nothing else", () => {
  const workflow = read(".github/workflows/nightly-schedule.yml");
  assert.match(workflow, /^on:\n  schedule:\n    - cron: "17,47 \* \* \* \*"\n  push:\n    branches: \[main\]\n  workflow_dispatch:\n\n/m);
  assert.match(workflow, /^permissions: \{\}$/m);
  assert.match(workflow, /^concurrency:\n  group: nightly-schedule\n  cancel-in-progress: false$/m);
  const jobs = jobsOf(workflow);
  assert.deepEqual(jobs.map(([name]) => name), ["start"]);
  const job = jobs[0][1];
  assert.match(job, /^    if: github\.repository == 'lpm-dev\/rust-client' && github\.ref == 'refs\/heads\/main'$/m);
  assert.match(job, /^    permissions:\n      actions: write\n      contents: read\n    steps:/m);
  assert.match(job, /^          sparse-checkout: npm\/release\n          persist-credentials: false$/m);
  assert.match(job, /^        run: node npm\/release\/nightly-schedule\.mjs --repository "\$GITHUB_REPOSITORY"$/m);

  const script = read("npm/release/nightly-schedule.mjs");
  const writes = [...script.matchAll(/await call\("(POST|PUT|PATCH|DELETE)", `([^`]+)`, \{([^}]*\{[^}]*\}[^}]*)\}/g)].map(
    ([, method, target, body]) => `${method} ${target} ${body.replace(/\s+/g, " ").trim()}`,
  );
  assert.deepEqual(writes, [
    'POST repos/${repository}/actions/workflows/${RELEASE_WORKFLOW}/dispatches ref: "main", inputs: { channel: "nightly", mode: "full" },',
    'POST repos/${repository}/actions/workflows/${RETRY_WORKFLOW}/dispatches ref: "main", inputs: { run_id: String(started.id) },',
  ]);
  assert.equal(script.match(/await call\("(?:POST|PUT|PATCH|DELETE)"/g)?.length, 2);
  assert.match(script, /^const RELEASE_WORKFLOW = "release\.yml";$/m);
  assert.match(script, /^const RETRY_WORKFLOW = "release-runner-retry\.yml";$/m);
  assert.match(script, /const tries = method === "GET" \? 3 : 1;/, "a dispatch must never be replayed");

  const release = read(".github/workflows/release.yml");
  assert.match(release, /^on:\n  workflow_dispatch:\n/m, "release.yml has no schedule of its own");
  assert.doesNotMatch(release, /event_name == 'schedule'|"\$GITHUB_EVENT_NAME" = "schedule"/);
});
