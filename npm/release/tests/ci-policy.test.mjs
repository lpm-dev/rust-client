import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

test("live OSV contracts run separately on scheduled and manual CI", () => {
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const job = workflow.match(/^  osv-live:\n([\s\S]*?)(?=^  [a-z][\w-]*:)/m)?.[1];
  assert.ok(job, "missing separate live OSV job");
  assert.match(job, /if: github\.event_name == 'workflow_dispatch' \|\| github\.event_name == 'schedule'/);
  assert.match(job, /cargo build --locked -p lpm-cli --bin lpm-rs/);
  assert.match(job, /python3 scripts\/ci\/nextest-run\.py --locked -p lpm-workflows --test osv_live --run-ignored only/);
  assert.doesNotMatch(job, /continue-on-error|LPM_OSV_URL/);
});

test("CI runs for pull requests targeting main and native stack branches", () => {
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const trigger = workflow.match(/^  pull_request:\n((?:    .*\n)*)/m)?.[1];

  assert.ok(trigger, "missing pull_request trigger");
  const branches = trigger.match(/^    branches: \[([^\]]+)\]$/m)?.[1]
    .split(",")
    .map((branch) => branch.trim().replace(/^["']|["']$/g, ""));
  assert.ok(branches, "missing pull_request base branch policy");
  for (const base of ["main", "codex/bun-converter-exit-race", "codex/organization-browser-env"]) {
    assert.ok(
      branches.some((pattern) => pattern === base || (pattern === "codex/**" && base.startsWith("codex/"))),
      `CI does not run for PRs targeting ${base}`,
    );
  }
  assert.match(workflow, /^  push:\n    branches: \[main\]$/m);
});

test("CI compiles experimental HTTP/3 with the required reqwest cfg", () => {
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const start = workflow.indexOf("\n  experimental-http3:\n");
  const end = workflow.indexOf("\n  test:\n", start + 1);

  assert.notEqual(start, -1, "missing experimental-http3 CI job");
  assert.notEqual(end, -1, "experimental-http3 job must run before the test job");

  const job = workflow.slice(start, end);
  assert.match(job, /^\s+RUSTFLAGS: "--cfg reqwest_unstable"$/m);
  assert.match(job, /cargo check --locked -p lpm-registry --all-features/);
  assert.match(job, /cargo check --locked -p lpm-cli --features experimental-http3/);
});

function readWorkflow(name) {
  return fs
    .readFileSync(path.join(repoRoot, ".github/workflows", name), "utf8")
    .replaceAll("\r\n", "\n");
}

function readCiWorkflow() {
  return readWorkflow("ci.yml");
}

function ciJob(workflow, id) {
  return workflow.match(new RegExp(`^  ${id}:\\n([\\s\\S]*?)(?=^  [a-z][\\w-]*:$|(?![\\s\\S]))`, "m"))?.[1];
}

function ciStep(job, name) {
  return job.match(new RegExp(`^      - name: ${escapeRegExp(name)}\\n([\\s\\S]*?)(?=^      - |(?![\\s\\S]))`, "m"))?.[1];
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

test("the required macOS check fails unless every macOS job passes", {
  skip: process.platform === "win32" && "runs the gate script with bash and jq",
}, () => {
  const workflow = readCiWorkflow();
  const gate = ciJob(workflow, "macos-workspace");
  assert.ok(gate, "missing macos-workspace job");
  assert.match(gate, /^    name: macOS workspace checks$/m);
  assert.match(gate, /^    permissions: \{\}$/m, "the gate reads no repository content");
  assert.match(
    gate,
    /^    if: \$\{\{ always\(\) && !github\.event\.pull_request\.draft \}\}$/m,
    "a gate skipped by a failed job counts as passing",
  );
  const needs = gate.match(/^    needs: \[([^\]]+)\]$/m)?.[1].split(",").map((job) => job.trim());
  assert.deepEqual(needs, ["macos-workspace-tests", "macos-build-checks"]);
  assert.match(macosWorkspaceTests(), /^    runs-on: macos-latest$/m, "macos-workspace-tests must run on macOS");
  assert.match(ciJob(workflow, "macos-build-checks") ?? "", /^    runs-on: macos-latest$/m, "macos-build-checks must run on macOS");

  const step = ciStep(gate, "Require every macOS job to pass");
  assert.ok(step, "missing macOS gate step");
  assert.match(step, /^          NEEDS: \$\{\{ toJSON\(needs\) \}\}$/m);
  assert.match(
    step,
    /^          DEFERRED: \$\{\{ github\.event_name == 'pull_request' && 'macos-workspace-tests' \|\| '' \}\}$/m,
    "only a pull request leaves the workspace tests to Full CI",
  );
  const script = step
    .match(/^        run: \|\n((?:          .*\n|\n)+)/m)?.[1]
    .replace(/^ {10}/gm, "");
  assert.ok(script, "missing macOS gate script");

  const gateStatus = (results, deferred = "") => {
    const reported = Object.fromEntries(needs.map((job, index) => [job, { result: results[index], outputs: {} }]));
    return spawnSync("bash", ["-e", "-c", script], {
      env: { ...process.env, NEEDS: JSON.stringify(reported), DEFERRED: deferred },
      encoding: "utf8",
    }).status;
  };
  assert.equal(gateStatus(["success", "success"]), 0);
  for (const result of ["failure", "cancelled", "skipped"]) {
    assert.notEqual(gateStatus([result, "success"]), 0, `gate passed with ${needs[0]} ${result}`);
    assert.notEqual(gateStatus(["success", result]), 0, `gate passed with ${needs[1]} ${result}`);
  }

  const onPullRequest = (results) => gateStatus(results, "macos-workspace-tests");
  assert.equal(onPullRequest(["skipped", "success"]), 0, "a pull request's gate must pass without the workspace tests");
  assert.equal(onPullRequest(["success", "success"]), 0);
  for (const result of ["failure", "cancelled"]) {
    assert.notEqual(onPullRequest([result, "success"]), 0, `a pull request's gate passed with ${needs[0]} ${result}`);
  }
  for (const result of ["failure", "cancelled", "skipped"]) {
    assert.notEqual(onPullRequest(["skipped", result]), 0, `a pull request's gate passed with ${needs[1]} ${result}`);
  }
});

function macosWorkspaceTests() {
  const job = ciJob(readWorkflow("macos-workspace-tests.yml"), "verify");
  assert.ok(job, "missing macOS workspace tests job");
  return job;
}

test("macOS workspace tests compile lpm-rs once, with the hermetic test feature", () => {
  const job = macosWorkspaceTests();
  assert.match(job, /^    name: macOS workspace tests$/m);
  assert.doesNotMatch(job, /^    needs:/m);
  assert.doesNotMatch(job, /cargo (?:build|check|clippy)\b/);

  const selection = escapeRegExp("--locked --workspace --features lpm-cli/internal-test-sigstore-mock");
  assert.match(
    ciStep(job, "Build workspace tests") ?? "",
    new RegExp(`^        run: cargo nextest run ${selection} --no-run$`, "m"),
  );
  assert.match(
    ciStep(job, "Workspace tests") ?? "",
    new RegExp(`^        run: scripts/ci/with-hermetic-workflow-cli\\.sh --prebuilt python3 scripts/ci/nextest-run\\.py ${selection} `, "m"),
  );
});

test("macOS clippy, keychain and app bundle checks run beside the workspace tests", () => {
  const job = ciJob(readCiWorkflow(), "macos-build-checks");
  assert.ok(job, "missing macos-build-checks job");
  assert.doesNotMatch(job, /^    needs:/m);
  assert.match(job, /^          cargo check --locked -p lpm-keyring$/m);
  assert.match(job, /^          cargo check --locked -p lpm-auth$/m);
  assert.match(job, /^          cargo check --locked -p lpm-vault$/m);
  assert.match(job, /run: cargo test --locked -p lpm-keyring --test keyring3_compatibility -- --ignored$/m);
  assert.match(job, /run: cargo clippy --workspace --all-targets --locked -- -D warnings$/m);
  assert.match(
    ciStep(job, "Assemble and validate unsigned macOS app bundle") ?? "",
    /^          cargo build --locked -p lpm-cli --bin lpm-rs\n/m,
    "the bundle must hold a binary built with the shipped features",
  );
});

test("Lint builds, tests and type-checks the skills dashboard and compares its committed bundle", () => {
  const job = ciJob(readCiWorkflow(), "lint");
  assert.ok(job, "missing lint job");
  const step = ciStep(job, "Skills dashboard UI tests and committed bundle");
  assert.ok(step, "missing skills dashboard step");
  assert.ok(
    job.indexOf("      - name: Install Node 22\n") < job.indexOf("      - name: Skills dashboard UI tests and committed bundle\n"),
    "the dashboard step must run after Node is installed",
  );
  assert.match(step, /^        working-directory: crates\/lpm-cli\/dashboard-ui$/m);
  assert.match(step, /^          npm ci --no-audit --no-fund$/m);
  assert.match(step, /^          npm test$/m);
  assert.match(step, /^          npm run check:dist$/m);

  const { scripts } = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "crates/lpm-cli/dashboard-ui/package.json"), "utf8"),
  );
  assert.equal(scripts.build, "tsc -b && vite build");
  assert.match(scripts["check:dist"], /^npm run build && /);
  assert.match(
    scripts["check:dist"],
    / && git add --intent-to-add -- \.\.\/src\/commands\/skills\/dashboard && git diff --exit-code -- \.\.\/src\/commands\/skills\/dashboard$/,
    "check:dist must also catch new, untracked build output",
  );
});

test("the CI workflow token can only read the repository", () => {
  const workflow = readCiWorkflow();
  assert.match(workflow, /^permissions:\n  contents: read\n/m);
  for (const grant of workflow.matchAll(/^ +permissions:(.*)$/gm)) {
    assert.equal(grant[1].trim(), "{}", `a job widens the workflow token: ${grant[0].trim()}`);
  }
});

const DRAFT_GATE = "${{ !github.event.pull_request.draft }}";
const DRAFT_GATE_AFTER_ANY_RESULT = "${{ always() && !github.event.pull_request.draft }}";

test("draft pull requests run no CI jobs, and marking one ready runs them all", () => {
  const pullRequestWorkflows = fs
    .readdirSync(path.join(repoRoot, ".github/workflows"))
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [name, readWorkflow(name)])
    .filter(([, workflow]) => /^  pull_request:$|^on:.*\bpull_request\b/m.test(workflowTriggers(workflow)));
  assert.ok(pullRequestWorkflows.some(([name]) => name === "ci.yml"), "CI no longer runs on pull requests");

  for (const [name, workflow] of pullRequestWorkflows.filter(([name]) => name !== "full-ci.yml")) {
    // Branch protection counts a skipped check as passing, so a draft's skipped
    // checks must be replaced by a full run the moment the PR is marked ready.
    const trigger = workflow.match(/^  pull_request:\n((?:    .*\n)*)/m)?.[1] ?? "";
    assert.match(
      trigger,
      /^    types: \[opened, synchronize, reopened, ready_for_review\]$/m,
      `${name} must run again when a draft is marked ready`,
    );

    const jobs = workflowJobs(workflow);
    assert.ok(jobs.length > 0, `${name} has no jobs`);
    for (const [id, job] of jobs) {
      const condition = job.match(/^    if: (.*)$/m)?.[1];
      assert.ok(
        condition === DRAFT_GATE || condition === DRAFT_GATE_AFTER_ANY_RESULT || skipsPullRequests(condition),
        `${name} job ${id} must skip draft PRs and nothing else (if: ${DRAFT_GATE}), ` +
          `or not run on pull requests; found ${condition ?? "no condition"}`,
      );
    }
  }
});

function workflowTriggers(workflow) {
  const jobs = workflow.indexOf("\njobs:\n");
  return jobs === -1 ? workflow : workflow.slice(0, jobs);
}

function workflowJobs(workflow) {
  const jobs = workflow.indexOf("\njobs:\n");
  if (jobs === -1) return [];
  return [...workflow.slice(jobs).matchAll(/^  ([a-z][\w-]*):\n([\s\S]*?)(?=^  [a-z][\w-]*:$|(?![\s\S]))/gm)]
    .map(([, id, job]) => [id, job]);
}

function skipsPullRequests(condition) {
  if (condition === undefined) return false;
  if (condition === "github.event_name != 'pull_request'") return true;
  return condition
    .split(" || ")
    .every((clause) => /^github\.event_name == '(?:push|schedule|workflow_dispatch)'$/.test(clause));
}

const FULL_TIER = ["windows-filesystem", "windows-filesystem-arm64", "macos-workspace-tests"];
const FULL_CI_EVENTS = "(github.event.action != 'labeled' || github.event.label.name == 'full-ci')";

function reusableCall(job) {
  return job.match(/^    uses: .*\n(?:    with:\n(?:      .*\n)+)?/m)?.[0];
}

test("pull request CI leaves the Windows filesystem gates and macOS workspace tests to Full CI", () => {
  const ci = readCiWorkflow();
  const fullCi = readWorkflow("full-ci.yml");
  for (const id of FULL_TIER) {
    const inCi = ciJob(ci, id);
    const inFullCi = ciJob(fullCi, id);
    assert.ok(inCi, `ci.yml is missing ${id}, which pushes to main run`);
    assert.ok(inFullCi, `full-ci.yml is missing ${id}`);
    assert.match(inCi, /^    if: github\.event_name != 'pull_request'$/m, `${id} must not run in pull request CI`);
    assert.ok(reusableCall(inCi), `${id} must call a reusable workflow`);
    assert.equal(reusableCall(inFullCi), reusableCall(inCi), `${id} must be the same job in both workflows`);
  }
  assert.match(ciJob(ci, "windows-filesystem-arm64"), /^      runner: windows-11-arm$/m);
});

test("Full CI runs its tier where the plan says, and never for a draft or an unrelated label", () => {
  const workflow = readWorkflow("full-ci.yml");
  const trigger = workflow.match(/^  pull_request:\n((?:    .*\n)*)/m)?.[1] ?? "";
  assert.match(trigger, /^    branches: \[main, "codex\/\*\*", "perf\/\*\*"\]$/m);
  assert.match(
    trigger,
    /^    types: \[opened, synchronize, reopened, ready_for_review, labeled\]$/m,
    "Full CI must run again when a draft is marked ready, and when its label is added",
  );
  assert.match(workflow, /^  workflow_dispatch:$/m);
  assert.match(workflow, /^permissions:\n  contents: read\n/m);

  assert.ok(
    workflow.includes(
      "  group: full-ci-${{ github.event_name == 'pull_request' && " + FULL_CI_EVENTS +
        " && format('pr-{0}', github.event.pull_request.number) || github.run_id }}\n  cancel-in-progress: true\n",
    ),
    "an unrelated label must not cancel the pull request's run",
  );

  const jobs = Object.fromEntries(workflowJobs(workflow));
  assert.deepEqual(Object.keys(jobs), ["plan", ...FULL_TIER, "report"]);
  assert.ok(
    jobs.plan.includes(`    if: \${{ !github.event.pull_request.draft && ${FULL_CI_EVENTS} }}\n`),
    "the plan must skip drafts and labels other than full-ci",
  );
  assert.match(jobs.plan, /^      run: \$\{\{ steps\.plan\.outputs\.run \}\}$/m);
  assert.match(
    jobs.plan,
    /^          LABELED: \$\{\{ contains\(github\.event\.pull_request\.labels\.\*\.name, 'full-ci'\) && 'yes' \|\| '' \}\}$/m,
  );
  for (const id of FULL_TIER) {
    assert.match(jobs[id], /^    needs: plan$/m, `${id} must wait for the plan`);
    assert.match(jobs[id], /^    if: \$\{\{ needs\.plan\.outputs\.run == 'true' \}\}$/m, `${id} must follow the plan`);
  }

  assert.match(jobs.report, new RegExp(`^    needs: \\[plan, ${FULL_TIER.join(", ")}\\]$`, "m"));
  assert.match(
    jobs.report,
    /^    if: \$\{\{ !cancelled\(\) && needs\.plan\.outputs\.run == 'true' \}\}$/m,
    "the result must be reported when a tier job fails, and not when the run is replaced",
  );
  assert.match(jobs.report, /^    permissions:\n      contents: read\n      pull-requests: read\n      statuses: write\n/m);
  assert.match(jobs.report, /^          NEEDS: \$\{\{ toJSON\(needs\) \}\}$/m);
  for (const [id, job] of Object.entries(jobs)) {
    if (id !== "report") assert.doesNotMatch(job, /^    permissions:/m, `${id} must not widen the workflow token`);
  }
});

function workflowFiles() {
  return fs
    .readdirSync(path.join(repoRoot, ".github/workflows"))
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [`.github/workflows/${name}`, readWorkflow(name)]);
}

function localActionFiles() {
  const actions = path.join(repoRoot, ".github/actions");
  const found = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name === "action.yml") {
        found.push([path.relative(repoRoot, full), fs.readFileSync(full, "utf8").replaceAll("\r\n", "\n")]);
      }
    }
  };
  walk(actions);
  return found;
}

function compositeSteps(action) {
  return [...action.matchAll(/^    - ([\s\S]*?)(?=^    - |(?![\s\S]))/gm)].map(([step]) => step);
}

const SAVES_ONLY_ON_MAIN = /^github\.ref == 'refs\/heads\/main' && github\.event_name != 'pull_request'(?: && (?:(?!\|\|).)+)?$/;

function stepCondition(step) {
  const block = step.match(/^      if: >-\n((?:        .*\n)+)/m)?.[1];
  if (block) return block.replace(/^ {8}/gm, "").trim().replace(/\s*\n\s*/g, " ");
  return step.match(/^      if: (.+)$/m)?.[1].trim();
}

test("only runs on main write the Actions cache", () => {
  for (const [file, text] of [...workflowFiles(), ...localActionFiles()]) {
    assert.doesNotMatch(
      text,
      /uses: actions\/cache@/,
      `${file} saves its cache on every event; restore with actions/cache/restore and save through a main-only step`,
    );
  }
  for (const [file, text] of workflowFiles()) {
    assert.doesNotMatch(text, /uses: actions\/cache\/save@/, `${file} must save through a shared action that only main runs`);
  }

  const savers = localActionFiles().filter(([, text]) => /uses: actions\/cache\/save@/.test(text));
  assert.deepEqual(
    savers.map(([file]) => file).sort(),
    [".github/actions/cargo-cache/save/action.yml", ".github/actions/prepare-verdaccio/action.yml"],
  );
  for (const [file, text] of savers) {
    for (const step of compositeSteps(text).filter((step) => /uses: actions\/cache\/save@/.test(step))) {
      assert.match(stepCondition(step) ?? "", SAVES_ONLY_ON_MAIN, `${file} saves a cache outside main`);
    }
  }
});

test("every job that restores the cargo cache saves it after its last build", () => {
  let restoring = 0;
  for (const [file, text] of workflowFiles()) {
    for (const [id, job] of workflowJobs(text)) {
      const restore = job.indexOf("uses: ./.github/actions/cargo-cache/restore\n");
      const saves = [...job.matchAll(/uses: \.\/\.github\/actions\/cargo-cache\/save\n/g)];
      if (restore === -1) {
        assert.equal(saves.length, 0, `${file} job ${id} saves a cargo cache it never restored`);
        continue;
      }
      restoring += 1;
      assert.equal(saves.length, 1, `${file} job ${id} must save its cargo cache once`);
      assert.ok(saves[0].index > restore, `${file} job ${id} saves its cargo cache before restoring it`);
      const after = job.slice(saves[0].index);
      assert.doesNotMatch(after, /\bcargo (?:build|test|nextest|clippy|check|rustc|run|miri|fuzz|doc)\b/, `${file} job ${id} builds after saving its cache`);
    }
  }
  assert.ok(restoring > 10, "the cargo cache is no longer restored where CI builds");
});

test("the cargo cache keeps only third-party build output", () => {
  const save = fs.readFileSync(path.join(repoRoot, ".github/actions/cargo-cache/save/action.yml"), "utf8");
  const steps = compositeSteps(save);
  const prune = steps.findIndex((step) => /cargo clean --locked --workspace\n/.test(step));
  const store = steps.findIndex((step) => /uses: actions\/cache\/save@/.test(step));
  assert.notEqual(prune, -1, "the workspace's own artifacts must be cleaned before saving");
  assert.ok(prune < store, "the cache must be pruned before it is saved");
  assert.match(steps[prune], /cargo clean --locked --workspace --release\n/, "optimized workspace artifacts must be cleaned too");
  assert.match(stepCondition(steps[prune]) ?? "", SAVES_ONLY_ON_MAIN, "only main may prune before saving");
  assert.match(steps[prune], /cargo clean --locked --workspace --target "\$triple"\n/, "cross-compiled workspace output must be pruned too");
  const fetch = steps.findIndex((step) => /cargo "\+\$pinned" fetch --locked\n/.test(step));
  assert.ok(fetch !== -1 && fetch < store, "a shared registry cache must hold every locked crate before it is saved");
  assert.match(stepCondition(steps[fetch]) ?? "", /env\.LPM_CARGO_CACHE_TARGET != 'true'/);
  for (const index of [prune, fetch, store]) {
    assert.match(steps[index], /^      continue-on-error: true$/m, "a cache that can't be saved must not fail the job");
  }
  assert.match(stepCondition(steps[store]) ?? "", /steps\.prune\.outcome != 'failure'/, "an unpruned cache must not be saved");
  assert.match(stepCondition(steps[store]) ?? "", /steps\.fetch\.outcome != 'failure'/);
  assert.match(stepCondition(steps[store]) ?? "", /steps\.fetch\.outputs\.skip != 'true'/, "a job without the pinned toolchain leaves the save to another");
  assert.match(steps[fetch], /tr -d '\\r' < rust-toolchain\.toml/, "Windows checks rust-toolchain.toml out with CRLF line endings");
  assert.match(steps[fetch], /2>\/dev\/null \|\| true\)/, "a missing pin must reach the skip, not end the step first");
  assert.match(steps[fetch], /if \[ -z "\$pinned" \] \|\|/, "an unreadable pin must skip the save, not match every toolchain");

  assert.match(steps[prune], /^        rm -rf target\/nextest$/m, "a saved cache must not carry one run's test reports into another");

  const restore = fs.readFileSync(path.join(repoRoot, ".github/actions/cargo-cache/restore/action.yml"), "utf8");
  const dropReports = compositeSteps(restore).find((step) => /rm -rf target\/nextest/.test(step)) ?? "";
  assert.match(dropReports, /^      if: steps\.key\.outputs\.target == 'true'$/m, "an older cache's test reports must not pass for this run's");
  assert.match(restore, /week="\$family\$\(date -u \+%G-W%V\)-"/, "keys start afresh each week, so stale artifacts don't live for ever");
  assert.match(restore, /if \[ "\$SAVES" != true \]; then\n {10}restore_keys\+=\$'\\n'"\$family"/, "only runs that don't save may build on older weeks' caches");
});

test("Windows gate steps build only the workflow test binaries they run", () => {
  const job = workflowJobs(readWorkflow("windows-filesystem-gate.yml")).find(([id]) => id === "verify")?.[1];
  assert.ok(job, "missing Windows gate job");
  let workflowSteps = 0;
  for (const [, name, body] of job.matchAll(/^      - name: (.*)\n([\s\S]*?)(?=^      - |(?![\s\S]))/gm)) {
    const script = body.match(/^        run: (?:[>|]-?\n)?([\s\S]*)$/m)?.[1] ?? "";
    for (const command of script.replace(/\n {10}(?=-)/g, " ").split("\n")) {
      if (!/(?:cargo nextest run|scripts\/ci\/nextest-run\.py)\b/.test(command) || !/-p lpm-workflows\b/.test(command)) continue;
      workflowSteps += 1;
      assert.match(command, /--test \w+/, `"${name}" compiles every workflow test binary to run a few`);
    }
  }
  assert.ok(workflowSteps > 5, "the Windows gate no longer runs workflow tests");
});

test("lpm-rs unit tests run in parallel processes, never serially in one", () => {
  const gate = workflowJobs(readWorkflow("windows-filesystem-gate.yml")).find(([id]) => id === "verify")?.[1] ?? "";
  assert.match(
    ciStep(gate, "Windows CLI unit tests") ?? "",
    /^        run: python scripts\/ci\/nextest-run\.py --locked -p lpm-cli --bin lpm-rs /m,
    "the Windows gate must run every lpm-rs unit test",
  );
  for (const [file, text] of workflowFiles()) {
    assert.doesNotMatch(
      text,
      /cargo test\b(?=[^\n]*(?:-p|--package) lpm-cli\b)(?=[^\n]*--bin lpm-rs\b)(?![^\n]*--bin lpm-rs [a-z_:]+ --)(?=[^\n]*--test-threads[= ]1\b)/,
      `${file} runs the lpm-rs unit tests one at a time`,
    );
  }
});

test("CI runs nextest with the profile that retries flaky tests and reports timings", () => {
  const config = fs.readFileSync(path.join(repoRoot, ".config/nextest.toml"), "utf8").replaceAll("\r\n", "\n");
  const profile = config.match(/^\[profile\.ci\]\n((?:(?!\[).*\n)*)/m)?.[1];
  assert.ok(profile, "missing nextest ci profile");
  assert.match(profile, /^retries = 1$/m);
  assert.match(config, /^\[profile\.ci\.junit\]\npath = "junit\.xml"$/m);
  for (const name of ["ci.yml", "windows-filesystem-gate.yml", "macos-workspace-tests.yml", "release.yml"]) {
    const env = readWorkflow(name).match(/^env:\n((?:  .*\n)+)/m)?.[1] ?? "";
    assert.match(env, /^  NEXTEST_PROFILE: ci$/m, `${name} must run nextest with the ci profile`);
  }
});

test("the compat audit builds one binary without LTO per platform", () => {
  const workflow = readWorkflow("audit-fixtures.yml");
  const env = workflow.match(/^env:\n((?:  .*\n)+)/m)?.[1] ?? "";
  assert.match(env, /^  CARGO_PROFILE_RELEASE_LTO: "false"$/m);
  assert.match(env, /^  CARGO_PROFILE_RELEASE_CODEGEN_UNITS: "16"$/m);
  const [[, job]] = workflowJobs(workflow);
  assert.equal(job.match(/cargo build /g)?.length, 1, "the audit must build lpm-rs once for both stores");
  assert.match(job, /^          LPM_STORE_VERSION: v1$/m);
  const ranV2 = "(steps.v2.outcome == 'success' || steps.v2.outcome == 'failure')";
  for (const name of ["Run audit fixtures (v1 rollback store)", "Upload v1 audit results"]) {
    assert.equal(
      ciStep(job, name)?.match(/^        if: (.*)$/m)?.[1],
      `\${{ !cancelled() && inputs.rollback-store && ${ranV2} }}`,
      `${name} must run after the v2 fixtures ran, pass or fail, and not after a setup failure`,
    );
  }
  const linux = ciJob(readCiWorkflow(), "audit-fixtures");
  assert.match(linux ?? "", /^      runner: ubuntu-latest\n      rollback-store: true$/m);
});

test("every test run under the retrying profile annotates its retried tests", () => {
  const wrapper = fs.readFileSync(path.join(repoRoot, "scripts/ci/nextest-run.py"), "utf8");
  assert.match(wrapper, /report\.unlink\(missing_ok=True\)\n    status = run\(\['cargo', 'nextest', 'run', \*arguments\]\)/,
    "a run that fails before writing its report must not reuse the last one");
  assert.match(wrapper, /run\(\[sys\.executable, str\(reporter\), str\(report\)\]\)\n    return status$/m, "the wrapper must keep nextest's status");
  for (const [file, text] of workflowFiles()) {
    if (!/^  NEXTEST_PROFILE: ci$/m.test(text)) continue;
    for (const line of text.split("\n").filter((line) => /cargo nextest run\b/.test(line))) {
      assert.match(line, /--no-run\b| -P audit /, `${file} runs tests outside scripts/ci/nextest-run.py: ${line.trim()}`);
    }
  }
  // Under Git Bash, Windows sandbox tests whose helper starts scripts as
  // another identity failed; the tests keep the shells they ran under before.
  const gate = workflowJobs(readWorkflow("windows-filesystem-gate.yml")).find(([id]) => id === "verify")?.[1] ?? "";
  const bash = [...gate.matchAll(/^      - name: (.*)\n((?:        (?!run:).*\n)*)        shell: bash$/gm)].map(([, name]) => name);
  assert.deepEqual(bash.sort(), ["Windows source removal and recursive-add recovery", "Windows version transactions and Git recovery"]);
  assert.doesNotMatch(gate, /python3 scripts\/ci\/nextest-run\.py/, "Windows runners call Python `python`");
});
