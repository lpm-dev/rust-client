import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");

test("live OSV contracts run separately, on the weekly schedule and by hand", () => {
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const job = workflow.match(/^  osv-live:\n([\s\S]*?)(?=^  [a-z][\w-]*:)/m)?.[1];
  assert.ok(job, "missing separate live OSV job");
  assert.match(job, /^    if: github\.event_name == 'workflow_dispatch' \|\| github\.event\.schedule == '0 9 \* \* 1'$/m);
  assert.match(job, /cargo build --locked -p lpm-cli --bin lpm-rs/);
  assert.match(job, /python3 scripts\/ci\/nextest-run\.py --locked -p lpm-workflows --test workflows_security -E 'test\(\/\^osv_live::\/\)' --run-ignored only/);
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
  for (const base of ["main", "codex/bun-converter-exit-race", "codex/organization-browser-env", "ci/stack"]) {
    assert.ok(
      branches.some((pattern) => pattern === base || (pattern.endsWith("/**") && base.startsWith(pattern.slice(0, -2)))),
      `CI does not run for PRs targeting ${base}`,
    );
  }
  assert.match(workflow, /^  push:\n    branches: \[main\]$/m);
});

test("CI compiles experimental HTTP/3 with the required reqwest cfg", () => {
  const workflow = fs
    .readFileSync(path.join(repoRoot, ".github/workflows/ci.yml"), "utf8")
    .replaceAll("\r\n", "\n");
  const job = ciJob(workflow, "experimental-http3");
  assert.ok(job, "missing experimental-http3 CI job");
  assert.match(job, /^\s+RUSTFLAGS: "--cfg reqwest_unstable"$/m);
  assert.match(job, /cargo check --locked -p lpm-registry --all-features/);
  assert.match(job, /cargo check --locked -p lpm-cli --features experimental-http3/);
});

// Windows checks text files out with CRLF line endings.
function readRepoFile(relative) {
  return fs.readFileSync(path.join(repoRoot, relative), "utf8").replaceAll("\r\n", "\n");
}

function readWorkflow(name) {
  return readRepoFile(`.github/workflows/${name}`);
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

function macosWorkspaceTests() {
  const job = ciJob(readWorkflow("macos-workspace-tests.yml"), "verify");
  assert.ok(job, "missing macOS workspace tests job");
  return job;
}

test("macOS workspace tests compile lpm-rs once, with the hermetic test feature", () => {
  const job = macosWorkspaceTests();
  assert.match(job, /^    name: macOS workspace tests \(\$\{\{ inputs\.suite \}\}\)$/m);
  assert.doesNotMatch(job, /^    needs:/m);
  assert.doesNotMatch(job, /cargo (?:build|check|clippy)\b/);

  const feature = "--features lpm-cli/internal-test-sigstore-mock";
  const full = escapeRegExp(`--locked --workspace ${feature}`);
  const build = ciStep(job, "Build workspace tests") ?? "";
  assert.match(build, /^        if: inputs\.suite == 'full'$/m);
  assert.match(build, new RegExp(`^        run: cargo nextest run ${full} --no-run$`, "m"));
  const run = ciStep(job, "Workspace tests") ?? "";
  assert.match(run, /^        if: inputs\.suite == 'full'$/m);
  assert.match(
    run,
    new RegExp(`^        run: scripts/ci/with-hermetic-workflow-cli\\.sh --prebuilt python3 scripts/ci/nextest-run\\.py ${full} `, "m"),
  );

  const chooseCrates = ciStep(job, "Choose the macOS crate tests") ?? "";
  assert.match(chooseCrates, /scripts\/ci\/macos-crate-tests\.sh\b/);

  const crates = escapeRegExp(`--locked "\${crates[@]}" ${feature}`);
  assert.match(
    ciStep(job, "Build crate tests") ?? "",
    new RegExp(`^ +cargo nextest run ${crates} --no-run$`, "m"),
  );
  assert.match(
    ciStep(job, "Crate tests") ?? "",
    new RegExp(`^ +scripts/ci/with-hermetic-workflow-cli\\.sh --prebuilt python3 scripts/ci/nextest-run\\.py ${crates} `, "m"),
  );
  const workflows = ciStep(job, "Build macOS workflow tests") ?? "";
  assert.match(workflows, /^ +run: cargo nextest run --locked -p lpm-workflows --test workflows_macos --no-run$/m);
  assert.doesNotMatch(workflows, /--features/, "a feature here would rebuild lpm-rs without the mock");
  assert.match(
    ciStep(job, "macOS workflow tests") ?? "",
    /^ +run: scripts\/ci\/with-hermetic-workflow-cli\.sh --prebuilt python3 scripts\/ci\/nextest-run\.py --locked -p lpm-workflows --test workflows_macos /m,
  );
});

test("the focused macOS suite runs the workflow tests with macOS-specific code, and never all of them", {
  skip: process.platform === "win32" && "runs the selection script with bash",
}, (t) => {
  const select = (root) => spawnSync("bash", [path.join(repoRoot, "scripts/ci/macos-workflow-tests.sh"), root], { encoding: "utf8" });
  const result = select(path.join(repoRoot, "tests/workflows/tests"));
  assert.equal(result.status, 0, result.stderr);
  const names = result.stdout.trim().split("\n");
  assert.ok(names.includes("self_update"), "self_update has macOS-specific code and must run on macOS");
  assert.ok(
    names.includes("patch"),
    "patch loads patch_contract/, whose case-variant tests only assert on a case-insensitive filesystem like macOS's",
  );
  for (const name of ["sandbox_filesystem_denial", "sandbox_network_denial", "lifecycle_containment", "env_folder_links"]) {
    assert.ok(names.includes(name), `${name} drives macOS-only product code (Seatbelt or the Keychain) through cfg(unix) and must run on macOS`);
  }
  assert.ok(
    names.includes("sessions"),
    "sessions drives the macOS listener checks (libproc) and the menu's control socket through cfg(unix) and must run on macOS",
  );
  assert.ok(names.includes("publish"), "publish has non-Linux assertions (cfg(not(target_os = \"linux\"))) and must run on macOS");
  assert.ok(!names.includes("install"), "the focused suite selected workflow tests without macOS-specific code");
  for (const name of names) {
    assert.ok(fs.existsSync(path.join(repoRoot, "tests/workflows/tests", `${name}.rs`)), `${name} is not a workflow test binary`);
  }

  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "lpm-macos-tests-"));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  fs.mkdirSync(path.join(fixture, "support"));
  fs.mkdirSync(path.join(fixture, "nested_contract"));
  fs.writeFileSync(path.join(fixture, "support/mod.rs"), '#[cfg(target_os = "macos")] fn helper() {}\n');
  fs.writeFileSync(path.join(fixture, "plain.rs"), "mod support;\n#[test] fn t() {}\n");
  fs.writeFileSync(path.join(fixture, "nested_contract/mod.rs"), '#[cfg(target_os = "macos")] #[test] fn t() {}\n');
  fs.writeFileSync(path.join(fixture, "nested.rs"), 'mod support;\n#[path = "nested_contract/mod.rs"]\nmod nested_contract;\n');
  fs.writeFileSync(path.join(fixture, "direct.rs"), '#[cfg(target_os = "macos")] #[test] fn t() {}\n');
  fs.writeFileSync(path.join(fixture, "not_linux.rs"), '#[cfg(not(target_os = "linux"))] #[test] fn t() {}\n');
  const product = ["sandbox_filesystem_denial", "sandbox_network_denial", "lifecycle_containment", "env_folder_links", "sessions"];
  for (const name of product) fs.writeFileSync(path.join(fixture, `${name}.rs`), "#[cfg(unix)] #[test] fn t() {}\n");
  const picked = select(fixture);
  assert.equal(picked.status, 0, picked.stderr);
  assert.deepEqual(
    picked.stdout.trim().split("\n"),
    ["direct", "nested", "not_linux", ...product].sort(),
    "shared support code must not select every binary",
  );

  fs.rmSync(path.join(fixture, "lifecycle_containment.rs"));
  const stale = select(fixture);
  assert.notEqual(stale.status, 0, "a renamed macOS product test would silently stop running on macOS");
  assert.match(stale.stderr, /lifecycle_containment\.rs is listed as a macOS product test but no longer exists/);

  const job = macosWorkspaceTests();
  assert.match(
    ciStep(job, "Verify macOS workflow harness coverage") ?? "",
    /scripts\/ci\/macos-workflow-tests\.sh --verify-harness\b/,
  );
});

test("macOS clippy, release warnings, keychain and app bundle checks run beside the workspace tests", () => {
  const job = ciJob(readCiWorkflow(), "macos-build-checks");
  assert.ok(job, "missing macos-build-checks job");
  assert.match(job, /^    needs: plan$/m, "the build checks must not wait for the workspace tests");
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
  for (const [id, job] of workflowJobs(workflow)) {
    const grant = job.match(/^    permissions:(.*)\n((?:      .*\n)*)/m);
    if (!grant) continue;
    if (grant[1].trim() === "{}") continue;
    assert.equal(grant[1].trim(), "", `job ${id} grants an unexpected token: ${grant[0]}`);
    for (const line of grant[2].trim().split("\n")) {
      // Only merge queue runs cancel the runs of their dead merge groups.
      if (id === "cancel-dead-groups" && line.trim() === "actions: write") continue;
      assert.match(line.trim(), /^[a-z-]+: read$/, `job ${id} widens the workflow token beyond reading: ${line.trim()}`);
    }
  }
});

const DRAFT_GATE = "${{ !github.event.pull_request.draft }}";
const DRAFT_GATE_AFTER_ANY_RESULT = "${{ always() && !github.event.pull_request.draft }}";

test("draft pull requests run no CI jobs and marking one ready runs the selected checks", () => {
  const pullRequestWorkflows = fs
    .readdirSync(path.join(repoRoot, ".github/workflows"))
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [name, readWorkflow(name)])
    .filter(([, workflow]) => /^  pull_request:$|^on:.*\bpull_request\b/m.test(workflowTriggers(workflow)));
  assert.ok(pullRequestWorkflows.some(([name]) => name === "ci.yml"), "CI no longer runs on pull requests");

  for (const [name, workflow] of pullRequestWorkflows) {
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
    const conditionOf = (job) => job?.match(/^    if: (.*)$/m)?.[1];
    const followsPlanIn = (job) =>
      /^    needs: plan$/m.test(job ?? "") && /^(?:needs\.plan\.outputs\.[a-z_]+ == 'true'|contains\(fromJSON\(needs\.plan\.outputs\.jobs \|\| '\[\]'\), '[a-z-]+'\))$/.test(conditionOf(job) ?? "");
    for (const [id, job] of jobs) {
      const condition = conditionOf(job);
      const followsPlan = followsPlanIn(job);
      // A retry runs only after the job it retries, which follows the plan.
      const retried = Object.entries(retriedBy()).find(([, retry]) => retry === id)?.[0];
      const retriesPlannedJob = name === "ci.yml" && retried !== undefined &&
        new RegExp(`^    needs: ${retried}$`, "m").test(job) && condition === retryCondition(retried) &&
        followsPlanIn(jobs.find(([other]) => other === retried)?.[1]);
      assert.ok(
        condition === DRAFT_GATE || condition === DRAFT_GATE_AFTER_ANY_RESULT || skipsPullRequests(condition) ||
          followsPlan || retriesPlannedJob,
        `${name} job ${id} must skip draft PRs and nothing else (if: ${DRAFT_GATE}), wait for a plan that does, ` +
          `retry a job that waits for it, or not run on pull requests; found ${condition ?? "no condition"}`,
      );
      if (followsPlan) {
        const plan = workflowJobs(workflow).find(([planId]) => planId === "plan")?.[1] ?? "";
        assert.match(plan, /^    if: \$\{\{ !github\.event\.pull_request\.draft \}\}$/m, `${name}'s plan must skip draft PRs`);
      }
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
    .every((clause) =>
      /^github\.event_name == '(?:push|schedule|workflow_dispatch|merge_group)'$/.test(clause) ||
      /^github\.event\.schedule == '[^']+'$/.test(clause));
}

function reusableCall(job) {
  return job.match(/^    uses: .*\n(?:    with:\n(?:      .*\n)+)?/m)?.[0];
}

function planScript() {
  return readRepoFile("scripts/ci/ci-plan.py");
}

function retriedBy() {
  const map = planScript().match(/^RETRIED_BY = \{([^}]*)\}/m)?.[1];
  assert.ok(map, "ci-plan.py has no RETRIED_BY map");
  return Object.fromEntries([...map.matchAll(/'([a-z0-9-]+)': '([a-z0-9-]+)'/g)].map(([, job, retry]) => [job, retry]));
}

function retryCondition(job) {
  return `\${{ !cancelled() && needs.${job}.result == 'abandoned' }}`;
}

function planJobs(group) {
  const set = planScript().match(new RegExp(`^${group} = frozenset\\(\\{([^}]*)\\}\\)`, "m"))?.[1];
  assert.ok(set, `ci-plan.py has no ${group} set`);
  return [...set.matchAll(/'([a-z0-9-]+)'/g)].map(([, job]) => job);
}

test("the merge queue runs CI, and nothing else sets a status branch protection reads", () => {
  const ci = readCiWorkflow();
  assert.match(workflowTriggers(ci), /^  merge_group:\n    types: \[checks_requested\]$/m);
  assert.ok(!fs.existsSync(path.join(repoRoot, ".github/workflows/full-ci.yml")), "the merge queue replaces Full CI");
  for (const [file, text] of workflowFiles()) {
    assert.doesNotMatch(text, /statuses: write/, `${file} sets commit statuses; the CI gate check is the only verdict`);
  }
});

test("every gated job waits for the plan and runs only when its tier is switched on", () => {
  const ci = readCiWorkflow();
  const tiers = { tier: planJobs("TIER"), platform: planJobs("PLATFORM"), post_merge: planJobs("POST_MERGE") };
  for (const [tier, jobs] of Object.entries(tiers)) {
    assert.ok(jobs.length > 0, `the ${tier} tier has no jobs`);
    for (const id of jobs) {
      const job = ciJob(ci, id);
      assert.ok(job, `ci.yml is missing ${id}`);
      assert.match(job, /^    needs: plan$/m, `${id} must wait for the plan`);
      if (["lint", "workspace-tests", "wiping-allocator-miri", "engine-compatibility", "macos-build-checks", "windows-clippy"].includes(id)) {
        assert.ok(job.includes(`    if: contains(fromJSON(needs.plan.outputs.jobs || '[]'), '${id}')\n`));
      } else {
        assert.match(job, new RegExp(`^    if: needs\\.plan\\.outputs\\.${tier} == 'true'$`, "m"), `${id} must run only in the ${tier} tier`);
      }
    }
  }
  for (const id of tiers.platform) {
    assert.ok(reusableCall(ciJob(ci, id)), `${id} must call a reusable workflow`);
  }
  assert.doesNotMatch(reusableCall(ciJob(ci, "windows-filesystem")), /runner: windows-11-arm|stress-tests: true/, "release verification runs these");
  assert.doesNotMatch(reusableCall(ciJob(ci, "macos-workspace-tests")), /suite: full/, "release verification runs the full macOS suite");
});

test("the plan only reads, and only merge queue runs can cancel runs, and nothing else", () => {
  const plan = ciJob(readCiWorkflow(), "plan");
  assert.ok(plan, "missing plan job");
  assert.match(plan, /^    if: \$\{\{ !github\.event\.pull_request\.draft \}\}$/m);
  assert.match(plan, /^    permissions:\n      actions: read\n      contents: read\n      pull-requests: read\n/m);
  const cancel = ciJob(readCiWorkflow(), "cancel-dead-groups");
  assert.ok(cancel, "missing the job that cancels dead merge-group runs");
  assert.match(cancel, /^    if: github\.event_name == 'merge_group'$/m, "only merge queue runs may get a token that cancels runs");
  assert.match(cancel, /^    permissions:\n      actions: write\n      contents: read\n/m);
  assert.match(cancel, /^          persist-credentials: false$/m, "the token that can cancel runs must not be left in .git/config");
  assert.match(ciStep(cancel, "Cancel the runs of dead merge groups") ?? "", /^        run: python3 scripts\/ci\/ci-plan\.py cancel$/m);
  assert.doesNotMatch(
    planScript().replace(/api\('POST', f'repos\/\{\{repo\}\}\/actions\/runs\/\{run\}\/cancel'\)/, ""),
    /api\('(?:POST|PUT|PATCH|DELETE)', f?'repos/,
    "the plan's write access is for cancelling dead merge-group runs and nothing else",
  );
  for (const output of ["mode", "tier", "platform", "post_merge", "packages", "jobs"]) {
    assert.match(plan, new RegExp(`^      ${output}: \\$\\{\\{ steps\\.plan\\.outputs\\.${output} \\}\\}$`, "m"));
  }
  const step = ciStep(plan, "Choose what this run tests") ?? "";
  assert.match(step, /^          MERGE_GROUP_HEAD_REF: \$\{\{ github\.event\.merge_group\.head_ref \}\}$/m);
  assert.match(step, /^          MERGE_GROUP_BASE_REF: \$\{\{ github\.event\.merge_group\.base_ref \}\}$/m);
  assert.match(step, /^          MERGE_FREEZE: \$\{\{ vars\.MERGE_FREEZE \}\}$/m);
  assert.match(step, /^        run: python3 scripts\/ci\/ci-plan\.py plan --github-output "\$GITHUB_OUTPUT"$/m);
});

test("no run on main replaces another's pending verification, and a rebuilt merge group replaces its dead run", () => {
  const ci = readCiWorkflow();
  assert.ok(
    ci.includes(
      "concurrency:\n  group: ci-${{ github.event_name == 'push' && github.sha || format('{0}-{1}', github.event_name, github.ref) }}\n" +
        "  cancel-in-progress: ${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}\n",
    ),
    "each push to main needs its own group, so a release candidate's push run is never cancelled while pending",
  );
});

test("main runs every tier daily, and the real-world audits weekly", () => {
  const triggers = workflowTriggers(readCiWorkflow());
  const crons = [...triggers.matchAll(/^    - cron: "([^"]+)"$/gm)].map(([, cron]) => cron);
  assert.deepEqual(crons, ["30 4 * * 0,2-6", "0 9 * * 1"], "one scheduled run each day, Mondays' also running the weekly audits");
  for (const id of ["osv-live", "fuzz-smoke", "realworld-audit", "top-npm-audit"]) {
    assert.match(
      ciJob(readCiWorkflow(), id) ?? "",
      /^    if: github\.event_name == 'workflow_dispatch' \|\| github\.event\.schedule == '0 9 \* \* 1'$/m,
      `${id} runs weekly and by hand`,
    );
  }
  assert.match(planScript(), /^def mode_for\(event,[^\n]*\n(?:.*\n)*?    return 'full'$/m, "scheduled runs take every tier");
});

test("the CI gate gives the verdict after every gated job, whatever their results", () => {
  const ci = readCiWorkflow();
  const gate = ciJob(ci, "gate");
  assert.ok(gate, "missing CI gate");
  assert.match(gate, /^    name: CI gate$/m, "branch protection requires the check by this name");
  assert.match(gate, /^    if: \$\{\{ always\(\) && !github\.event\.pull_request\.draft \}\}$/m);
  // Reading the run's jobs tells the gate whether a retried macOS job's first
  // attempt ever got a runner.
  assert.match(gate, /^    permissions:\n      actions: read\n      checks: read\n      contents: read\n      pull-requests: read\n/m);
  assert.ok(!ciJob(ci, "follow"), "a separate wait job leaves time between the last queue read and the verdict");
  const needs = gate.match(/^    needs: \[([^\]]+)\]$/m)?.[1].split(",").map((job) => job.trim()).sort();
  const gated = ["plan", ...planJobs("TIER"), ...planJobs("PLATFORM"), ...planJobs("POST_MERGE"), ...Object.values(retriedBy())].sort();
  assert.deepEqual(needs, gated);
  const step = ciStep(gate, "Require every job this run needs") ?? "";
  assert.match(step, /^          NEEDS: \$\{\{ toJSON\(needs\) \}\}$/m);
  assert.match(step, /^          MODE: \$\{\{ needs\.plan\.outputs\.mode \}\}$/m);
  assert.match(step, /^          MERGE_GROUP_HEAD_REF: \$\{\{ github\.event\.merge_group\.head_ref \}\}$/m);
  assert.match(step, /^          BASE_BRANCH: \$\{\{ github\.event\.merge_group\.base_ref \}\}$/m);
  const deadline = Number(step.match(/--deadline-minutes (\d+)$/m)?.[1]);
  const minutes = Number(gate.match(/^    timeout-minutes: (\d+)$/m)?.[1]);
  assert.ok(deadline >= 150, "a following member must outwait its top's platform tier");
  assert.ok(deadline < minutes && minutes < 180, "the wait must end before the gate's timeout, and both before the queue's 180 minutes");
  assert.match(
    step,
    /^        run: python3 scripts\/ci\/ci-plan\.py verdict --mode "\$MODE" --branch "\$\{BASE_BRANCH#refs\/heads\/\}" --deadline-minutes \d+$/m,
  );
});

function workflowFiles() {
  return fs
    .readdirSync(path.join(repoRoot, ".github/workflows"))
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [`.github/workflows/${name}`, readWorkflow(name)]);
}

function localActionFiles() {
  const found = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(path.join(repoRoot, dir), { withFileTypes: true })) {
      const relative = `${dir}/${entry.name}`;
      if (entry.isDirectory()) walk(relative);
      else if (entry.name === "action.yml") found.push([relative, readRepoFile(relative)]);
    }
  };
  walk(".github/actions");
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
  const save = readRepoFile(".github/actions/cargo-cache/save/action.yml");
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

  const restore = readRepoFile(".github/actions/cargo-cache/restore/action.yml");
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
  const cliLibStep = ciStep(gate, "Windows CLI library crate tests") ?? "";
  assert.match(
    cliLibStep,
    /python scripts\/ci\/nextest-run\.py --locked\b/,
    "the Windows CLI library crate step must run nextest with --locked",
  );
  assert.doesNotMatch(
    cliLibStep,
    /--no-run\b/,
    "the Windows CLI library crate step must execute tests, not compile only",
  );
  const cliLibCrates = fs.readdirSync(path.join(repoRoot, "crates"))
    .filter((name) => name.startsWith("lpm-cli-") && fs.existsSync(path.join(repoRoot, "crates", name, "Cargo.toml")))
    .sort();
  assert.ok(cliLibCrates.length > 0, "expected extracted lpm-cli-* workspace crates");
  for (const crateName of [...cliLibCrates, "lpm-sigstore"]) {
    assert.match(
      cliLibStep,
      new RegExp(`-p ${crateName}(?![\\w-])`),
      `the Windows gate must run unit tests for extracted CLI crate ${crateName}`,
    );
  }
  for (const [file, text] of workflowFiles()) {
    assert.doesNotMatch(
      text,
      /cargo test\b(?=[^\n]*(?:-p|--package) lpm-cli\b)(?=[^\n]*--bin lpm-rs\b)(?![^\n]*--bin lpm-rs [a-z_:]+ --)(?=[^\n]*--test-threads[= ]1\b)/,
      `${file} runs the lpm-rs unit tests one at a time`,
    );
  }
});

test("CI runs nextest with the profile that retries flaky tests and reports timings", () => {
  const config = readRepoFile(".config/nextest.toml");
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
  const wrapper = readRepoFile("scripts/ci/nextest-run.py");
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
  assert.deepEqual(bash.sort(), [
    "Fail-closed artifact downloads",
    "Windows source removal and recursive-add recovery",
    "Windows version transactions and Git recovery",
  ]);
  assert.doesNotMatch(gate, /python3 scripts\/ci\/nextest-run\.py/, "Windows runners call Python `python`");
});

test("upper stack members pair short checks only within their own run and keep both workspace runners", () => {
  const ci = readCiWorkflow();
  assert.ok(ciJob(ci, "plan").includes(
    "stacked: ${{ github.event_name == 'pull_request' && github.base_ref != 'main' && github.event.pull_request.head.repo.full_name == github.repository }}",
  ));
  assert.ok(ciJob(ci, "release-check").includes("max-parallel: ${{ needs.plan.outputs.stacked == 'true' && 1 || 2 }}"));
  assert.doesNotMatch(ciJob(ci, "workspace-tests"), /max-parallel|concurrency:/);
  const paired = [
    ["lint", "engine-compatibility"],
    ["windows-clippy", "wiping-allocator-miri"],
    ["musl", "experimental-http3"],
  ];
  const groups = workflowJobs(ci).filter(([, job]) => /^    concurrency:/m.test(job));
  assert.deepEqual(groups.map(([id]) => id).sort(), paired.flat().sort());
  for (const [first, second] of paired) {
    const prefix = "    concurrency: ci-${{ github.run_id }}-";
    assert.ok(ciJob(ci, first).includes(prefix + first + "\n"));
    assert.ok(ciJob(ci, second).includes(prefix + "${{ needs.plan.outputs.stacked == 'true' && '" + first + "' || '" + second + "' }}\n"));
  }
});

test("only leaf PRs use one partition and the plan pins PR changes to the checked-out merge base", () => {
  const plan = ciJob(readCiWorkflow(), "plan");
  assert.match(plan, /RUSTUP_TOOLCHAIN: stable/);
  assert.match(plan, /PR_BASE_SHA: \$\{\{ github.event.pull_request.base.sha \}\}/);
  assert.match(plan, /fetch-depth: \$\{\{ github.event_name == 'pull_request' && 2 \|\| 1 \}\}/);
  const job = ciJob(readCiWorkflow(), "workspace-tests");
  assert.match(job, /partition: \$\{\{ fromJSON\(needs.plan.outputs.mode == 'pr-leaf' && '\[1\]' \|\| '\[1,2\]'\) \}\}/);
  assert.match(job, /MODE: \$\{\{ needs.plan.outputs.mode \}\}/);
  assert.match(job, /PACKAGES: \$\{\{ needs.plan.outputs.packages \}\}/);
  assert.match(job, /PARTITION: \$\{\{ matrix.partition \}\}/);
  assert.match(ciStep(job, "Build workspace tests"), /run: python3 scripts\/ci\/workspace-tests\.py build$/m);
  assert.match(ciStep(job, "Workspace tests"), /run: python3 scripts\/ci\/workspace-tests\.py run$/m);
});

test("release verification runs what pull requests leave out", () => {
  const release = readWorkflow("release.yml");
  const reusable = (id) => {
    const job = workflowJobs(release).find(([name]) => name === id)?.[1];
    assert.ok(job, `release.yml is missing ${id}`);
    assert.match(job, /^    needs: release-metadata$/m);
    assert.match(job, /mode == 'candidate' \|\| needs\.release-metadata\.outputs\.mode == 'full'/, `${id} must verify candidates and nightlies`);
    return job;
  };
  const x64 = reusable("verify-windows-filesystem");
  assert.match(x64, /^    uses: \.\/\.github\/workflows\/windows-filesystem-gate\.yml\n    with:\n      stress-tests: true$/m);
  const arm64 = reusable("verify-windows-filesystem-arm64");
  assert.match(arm64, /^    uses: \.\/\.github\/workflows\/windows-filesystem-gate\.yml\n    with:\n      runner: windows-11-arm\n      stress-tests: true$/m);
  const macos = reusable("verify-macos-workspace");
  assert.match(macos, /^    uses: \.\/\.github\/workflows\/macos-workspace-tests\.yml\n    with:\n      suite: full$/m);
  const audit = reusable("verify-audit-windows");
  assert.match(audit, /^    uses: \.\/\.github\/workflows\/audit-fixtures\.yml\n    with:\n      runner: windows-latest$/m);

  for (const id of ["build", "build-windows"]) {
    const job = workflowJobs(release).find(([name]) => name === id)?.[1] ?? "";
    assert.match(job, /^    needs: release-metadata$/m);
    assert.doesNotMatch(job, /secrets\.|environment:|id-token:|: write$/m);
    assert.match(job, /mode == 'candidate' \|\| needs\.release-metadata\.outputs\.mode == 'full'/);
  }
  for (const id of ["sign-macos", "sign-windows"]) {
    const job = workflowJobs(release).find(([name]) => name === id)?.[1] ?? "";
    for (const verification of ["verify-windows-filesystem", "verify-windows-filesystem-arm64", "verify-macos-workspace", "verify-audit-windows"]) {
      assert.match(job, new RegExp(`^      - ${verification}$`, "m"), `${id} must wait for ${verification}`);
      assert.match(job, new RegExp(`needs\\.${verification}\\.result == 'success' &&`), `${id} must not sign after ${verification} fails`);
    }
  }

  const gate = readWorkflow("windows-filesystem-gate.yml");
  assert.match(gate, /^      stress-tests:\n(?:        .*\n)*        type: boolean\n        default: false$/m);
  assert.match(
    ciStep(workflowJobs(gate).find(([id]) => id === "verify")?.[1] ?? "", "Windows extractor file-count stress tests") ?? "",
    /^        if: inputs\.stress-tests$/m,
  );
});

test("Linux runs the lpm-rs and lpm-sigstore unit tests built as they ship, without the Sigstore mock", () => {
  const job = ciJob(readCiWorkflow(), "special-tests");
  assert.ok(job, "missing Linux special-environment tests");
  const cliStep = ciStep(job, "CLI unit tests without the Sigstore mock") ?? "";
  assert.match(cliStep, /^        run: python3 scripts\/ci\/nextest-run\.py --locked -p lpm-cli --bin lpm-rs --no-fail-fast /m);
  assert.doesNotMatch(cliStep, /--features|with-hermetic-workflow-cli/, "the shipped build's own rejection paths only compile without the mock");
  const sigstoreStep = ciStep(job, "Sigstore unit tests without the Sigstore mock") ?? "";
  assert.match(sigstoreStep, /^        run: python3 scripts\/ci\/nextest-run\.py --locked -p lpm-sigstore --lib --no-fail-fast /m);
  assert.doesNotMatch(sigstoreStep, /--features|with-hermetic-workflow-cli/, "the shipped sigstore rejection paths only compile without the mock");

  for (const dir of fs.readdirSync(path.join(repoRoot, "crates"))) {
    const manifest = path.join(repoRoot, "crates", dir, "Cargo.toml");
    if (!fs.existsSync(manifest) || dir === "lpm-cli" || dir === "lpm-sigstore") continue;
    const text = fs.readFileSync(manifest, "utf8");
    assert.doesNotMatch(
      text,
      /internal-test-sigstore-mock/,
      `only lpm-cli may forward lpm-sigstore/internal-test-sigstore-mock (found in crates/${dir}/Cargo.toml)`,
    );
  }

  const rootManifest = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const workspaceDepSections = rootManifest
    .split(/\r?\n(?=\[)/)
    .filter((section) => /^\[workspace\.dependencies(?:\.|\])/.test(section));
  for (const section of workspaceDepSections) {
    assert.doesNotMatch(
      section,
      /["']test-support["']/,
      "Cargo.toml [workspace.dependencies] must not enable test-support by default",
    );
  }

  for (const dir of fs.readdirSync(path.join(repoRoot, "crates"))) {
    const manifest = path.join(repoRoot, "crates", dir, "Cargo.toml");
    if (!fs.existsSync(manifest) || dir === "lpm-cli-test-support") continue;
    const text = fs.readFileSync(manifest, "utf8");
    const sections = text.split(/\r?\n(?=\[)/);
    for (const section of sections) {
      if (/^\[(?:target\.[^\]]+\.)?dependencies(?:\.|\])/.test(section)) {
        assert.doesNotMatch(
          section,
          /["']test-support["']/,
          `crates/${dir}/Cargo.toml must keep test-support features strictly in [dev-dependencies]`,
        );
        for (const line of section.split(/\r?\n/)) {
          if (/^\s*lpm-cli-test-support\s*=/.test(line)) {
            assert.match(
              line,
              /optional\s*=\s*true/,
              `crates/${dir}/Cargo.toml may depend on lpm-cli-test-support in [dependencies] only as optional = true`,
            );
          }
        }
      } else if (/^\[features\]/.test(section)) {
        for (const line of section.split(/\r?\n/).slice(1)) {
          const trimmed = line.replace(/#.*$/, "").trim();
          if (!trimmed || /^test-support\s*=/.test(trimmed)) continue;
          assert.doesNotMatch(
            trimmed,
            /["'](?:[^"']*\/)?test-support["']/,
            `crates/${dir}/Cargo.toml [features] must not forward test-support in non-test feature (${trimmed})`,
          );
        }
      }
    }
  }
});

test("each cargo build cache belongs to one job, so one job's first save can't freeze another's build", () => {
  const owners = new Map();
  for (const [file, text] of workflowFiles()) {
    for (const [id, job] of workflowJobs(text)) {
      const restore = job.match(/uses: \.\/\.github\/actions\/cargo-cache\/restore\n        with:\n((?:          .*\n)+)/)?.[1];
      if (!restore || !/^          target: true$/m.test(restore)) continue;
      const name = restore.match(/^          name: (.+)$/m)?.[1];
      const owner = `${file} ${id}`;
      assert.ok(!owners.has(name) || owners.get(name) === owner, `${owner} and ${owners.get(name)} share the ${name} build cache`);
      owners.set(name, owner);
    }
  }
  assert.ok(owners.size > 5, "build caches are no longer restored");
});

test("only ci.yml's gate can report the CI gate check", () => {
  for (const [file, text] of workflowFiles()) {
    const gates = [...text.matchAll(/^    name: CI gate$/gm)];
    assert.equal(gates.length, file === ".github/workflows/ci.yml" ? 1 : 0, `${file} reports a check named CI gate`);
    assert.doesNotMatch(text, /^\s+(?:checks|statuses): write$/m, `${file} can write checks or statuses that branch protection reads`);
  }
});

test("every ci.yml job that can run in the merge queue feeds the gate", () => {
  const ci = readCiWorkflow();
  const gate = ciJob(ci, "gate");
  const needs = new Set(gate.match(/^    needs: \[([^\]]+)\]$/m)[1].split(",").map((job) => job.trim()));
  const outsideQueue = (condition) =>
    condition !== undefined &&
    condition.split(" || ").every((clause) =>
      /^github\.event_name == '(?:push|schedule|workflow_dispatch)'$/.test(clause) ||
      /^github\.event\.schedule == '[^']+'$/.test(clause));
  for (const [id, job] of workflowJobs(ci)) {
    // Cancelling dead runs decides nothing, and only warns when it fails.
    if (id === "gate" || id === "cancel-dead-groups" || needs.has(id)) continue;
    assert.ok(outsideQueue(job.match(/^    if: (.*)$/m)?.[1]), `${id} can run in the merge queue without the gate waiting for it`);
  }
});

test("artifact downloads need no Info-ZIP, and both Windows architectures prove it before a release needs it", () => {
  const script = readRepoFile("scripts/ci/download-verified-artifact.sh");
  assert.doesNotMatch(script, /\b(?:zipinfo|unzip)\b/, "runner images don't promise Info-ZIP");
  assert.match(script, /"\$python" -I "\$\(dirname "\$0"\)\/extract-verified-zip\.py" "\$archive" "\$output_directory"/);
  const windows = ciJob(readCiWorkflow(), "windows-platform-backends");
  assert.ok(windows, "missing the Windows platform backend job");
  assert.match(
    ciStep(windows, "Fail-closed artifact downloads on Windows") ?? "",
    /^        shell: bash\n        run: bash scripts\/ci\/test-download-verified-artifact\.sh$/m,
  );
  assert.match(
    ciStep(windows, "Archive extraction rules on Windows") ?? "",
    /^        run: python -I -m unittest discover -s scripts\/tests -p test_extract_verified_zip\.py$/m,
  );
  assert.match(
    ciStep(ciJob(readCiWorkflow(), "lint"), "Test fail-closed artifact download lifecycle") ?? "",
    /^        run: bash scripts\/ci\/test-download-verified-artifact\.sh$/m,
  );
  // The gate also runs on windows-11-arm in release verification, before
  // any release job downloads there.
  assert.match(
    ciStep(ciJob(readWorkflow("windows-filesystem-gate.yml"), "verify"), "Fail-closed artifact downloads") ?? "",
    /^        shell: bash\n        run: bash scripts\/ci\/test-download-verified-artifact\.sh$/m,
  );
});

test("Cargo build caches store only target and restore dependencies from the shared registry cache", () => {
  const restore = readRepoFile(".github/actions/cargo-cache/restore/action.yml");
  assert.match(restore, /if \[ "\$TARGET" = true \]; then paths=target; fi/);
  assert.match(restore, /name: Restore shared registry\n      if: steps.key.outputs.target == 'true'/);
  assert.match(restore, /registry_family="cargo-\$RUNNER_OS-\$RUNNER_ARCH-registry-registry-"/);
  assert.ok(restore.includes("registry_paths=$'~/.cargo/registry/index\\n~/.cargo/registry/cache\\n~/.cargo/git/db'"));
});

test("main macOS builds refill a missing registry independently of their target cache", () => {
  const restore = readRepoFile(".github/actions/cargo-cache/restore/action.yml");
  const save = compositeSteps(readRepoFile(".github/actions/cargo-cache/save/action.yml"));
  assert.match(ciJob(readCiWorkflow(), "macos-build-checks"), /name: macos-build-checks\n +target: true/);
  assert.match(restore, /inputs\.name == 'macos-build-checks' && steps\.registry\.outputs\.cache-hit != 'true'/);
  assert.match(restore, /restore-keys: \$\{\{ steps\.key\.outputs\.registry-restore-keys \}\}/);
  const fetch = save.find((step) => step.includes('cargo "+$pinned" fetch --locked'));
  assert.match(stepCondition(fetch), /env\.LPM_CARGO_REGISTRY_KEY != ''/);
  const registry = save.find((step) => step.includes("key: ${{ env.LPM_CARGO_REGISTRY_KEY }}"));
  assert.match(registry, /path: \$\{\{ env\.LPM_CARGO_REGISTRY_PATHS \}\}/);
  assert.match(stepCondition(registry), /env\.LPM_CARGO_REGISTRY_KEY != '' && steps\.fetch\.outcome == 'success' && steps\.fetch\.outputs\.skip != 'true'/);
  assert.doesNotMatch(stepCondition(registry), /LPM_CARGO_CACHE_HIT/);
});

test("build jobs restore the exact registry entry that the registry job saves", {
  skip: process.platform === "win32" && "runs the cache key script with bash",
}, () => {
  const restore = readRepoFile(".github/actions/cargo-cache/restore/action.yml");
  const script = compositeSteps(restore)[0].split("      run: |\n")[1];
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "cargo-cache-"));
  function outputs(name, target, saves) {
    const result = spawnSync("bash", ["-c", script], {
      cwd: directory,
      encoding: "utf8",
      env: {
        ...process.env, NAME: name, TARGET: String(target), SOURCES: "locked", SAVES: String(saves),
        RUNNER_OS: "Linux", RUNNER_ARCH: "X64", GITHUB_OUTPUT: name, GITHUB_ENV: name + ".env",
      },
    });
    assert.equal(result.status, 0, result.stderr);
    return fs.readFileSync(path.join(directory, name), "utf8").replaceAll("\r\n", "\n");
  }
  try {
    const registry = outputs("registry", false, true);
    const build = outputs("linux-test", true, false);
    const main = outputs("macos-build-checks", true, true);
    const key = registry.match(/^key=(.+)$/m)[1];
    const paths = registry.match(/^paths<<LPM_CARGO_CACHE_PATHS\n([^<]+?)\nLPM_CARGO_CACHE_PATHS$/m)[1];
    assert.ok(build.includes(`registry-key=${key}\n`));
    assert.ok(build.includes(`registry-paths<<LPM_REGISTRY_PATHS\n${paths}\nLPM_REGISTRY_PATHS\n`));
    assert.match(build, /^paths<<LPM_CARGO_CACHE_PATHS\ntarget\nLPM_CARGO_CACHE_PATHS$/m);
    assert.equal(paths, "~/.cargo/registry/index\n~/.cargo/registry/cache\n~/.cargo/git/db");
    const week = key.slice(0, -"locked".length);
    assert.ok(main.includes(`registry-restore-keys<<LPM_REGISTRY_KEYS\n${week}\nLPM_REGISTRY_KEYS\n`));
    assert.ok(build.includes(`registry-restore-keys<<LPM_REGISTRY_KEYS\n${week}\ncargo-Linux-X64-registry-registry-\nLPM_REGISTRY_KEYS\n`));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
