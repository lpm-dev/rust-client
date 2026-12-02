import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { candidateCiRun, resolveCandidateCi } from "../verify-candidate-ci.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const REPOSITORY = "lpm-dev/rust-client";
const SHA = "a".repeat(40);
const OTHER_SHA = "b".repeat(40);

function pushRun(id, overrides = {}) {
  return {
    id,
    path: ".github/workflows/ci.yml",
    event: "push",
    head_branch: "main",
    head_sha: SHA,
    run_attempt: 1,
    status: "completed",
    conclusion: "success",
    repository: { full_name: REPOSITORY },
    head_repository: { full_name: REPOSITORY },
    ...overrides,
  };
}

function gate(overrides = {}) {
  return { name: "CI gate", status: "completed", conclusion: "success", head_sha: SHA, ...overrides };
}

function verdict(runs, jobs) {
  return candidateCiRun({ repository: REPOSITORY, sha: SHA, runs, jobsByRun: new Map(jobs) });
}

test("a candidate reuses main CI when the exact commit's push run passed the CI gate", () => {
  assert.equal(verdict([pushRun(7)], [[7, [{ name: "Plan", conclusion: "success" }, gate()]]]), 7);
});

test("a push run whose CI gate passed after a macOS retry verifies the candidate although the run failed", () => {
  // GitHub concludes a run failed when one of its jobs found no runner, even
  // after the job's retry in the same run passed and the gate accepted it.
  const run = pushRun(8, { conclusion: "failure" });
  const jobs = [{ name: "macOS clippy, release warnings, keychain and app bundle checks", conclusion: "cancelled" }, gate()];
  assert.equal(verdict([run], [[8, jobs]]), 8);
});

test("a candidate is refused unless the CI gate passed for the exact commit", () => {
  for (const jobs of [
    [gate({ conclusion: "failure" })],
    [gate({ conclusion: "skipped" })],
    [gate({ conclusion: "cancelled" })],
    [gate({ status: "in_progress", conclusion: null })],
    [gate({ head_sha: OTHER_SHA })],
    [gate(), gate()],
    [{ name: "Lint", conclusion: "success" }],
    [],
  ]) {
    assert.throws(() => verdict([pushRun(9)], [[9, jobs]]), /no push run of \.github\/workflows\/ci\.yml on main passed CI gate/);
  }
});

test("only a completed push to main of this repository's CI workflow verifies the candidate", () => {
  for (const overrides of [
    { event: "merge_group" },
    { event: "pull_request" },
    { event: "workflow_dispatch" },
    { head_branch: "release" },
    { head_sha: OTHER_SHA },
    { path: ".github/workflows/release.yml" },
    { status: "in_progress" },
    { run_attempt: 0 },
    { run_attempt: undefined },
    { repository: { full_name: "fork/rust-client" } },
    { head_repository: { full_name: "fork/rust-client" } },
  ]) {
    assert.throws(() => verdict([pushRun(10, overrides)], [[10, [gate()]]]), /no push run/, JSON.stringify(overrides));
  }
});

test("any passing push run of the commit verifies the candidate, such as a rerun after a failed one", () => {
  assert.equal(verdict([pushRun(11), pushRun(12)], [[11, [gate({ conclusion: "failure" })]], [12, [gate()]]]), 12);
});

test("malformed inputs are refused", () => {
  assert.throws(() => candidateCiRun({ repository: "not a repo", sha: SHA, runs: [], jobsByRun: new Map() }), /repository/);
  assert.throws(() => candidateCiRun({ repository: REPOSITORY, sha: "abc", runs: [], jobsByRun: new Map() }), /commit SHA/);
});

function fakeGitHub(responses) {
  const requested = [];
  const fetchImpl = async (url, options) => {
    const parsed = new URL(url);
    requested.push(parsed);
    assert.equal(options.headers.Authorization, "Bearer token");
    const body = responses.get(parsed.pathname);
    return { ok: Boolean(body), status: body ? 200 : 502, json: async () => body };
  };
  const resolve = () => resolveCandidateCi({ repository: REPOSITORY, sha: SHA, token: "token", fetchImpl });
  return { requested, resolve };
}

const RUNS_PATH = "/repos/lpm-dev/rust-client/actions/workflows/ci.yml/runs";

test("the resolver reads main's push runs of the commit and the jobs of the attempt it read", async () => {
  const { requested, resolve } = fakeGitHub(new Map([
    [RUNS_PATH, { total_count: 2, workflow_runs: [pushRun(21, { conclusion: "failure", run_attempt: 2 }), pushRun(22, { event: "merge_group" })] }],
    ["/repos/lpm-dev/rust-client/actions/runs/21/attempts/2/jobs", { total_count: 1, jobs: [gate()] }],
  ]));
  assert.equal(await resolve(), 21);
  const [runs, jobs] = requested;
  assert.equal(runs.searchParams.get("branch"), "main");
  assert.equal(runs.searchParams.get("event"), "push");
  assert.equal(runs.searchParams.get("head_sha"), SHA);
  assert.equal(runs.searchParams.get("status"), null, "a run that failed only for a missing macOS runner must still be read");
  assert.equal(jobs.pathname, "/repos/lpm-dev/rust-client/actions/runs/21/attempts/2/jobs", "a rerun started after the run was read must not answer for it");
  assert.equal(requested.length, 2, "jobs are read only for runs that can verify the candidate");
});

test("a passing run verifies the candidate even when another run's jobs cannot be read", async () => {
  const { resolve } = fakeGitHub(new Map([
    [RUNS_PATH, { total_count: 2, workflow_runs: [pushRun(31), pushRun(32)] }],
    ["/repos/lpm-dev/rust-client/actions/runs/32/attempts/1/jobs", { total_count: 1, jobs: [gate()] }],
  ]));
  assert.equal(await resolve(), 32);
});

test("a candidate whose runs' jobs cannot be read is refused with the reason", async () => {
  const { resolve } = fakeGitHub(new Map([[RUNS_PATH, { total_count: 1, workflow_runs: [pushRun(41)] }]]));
  await assert.rejects(resolve, /no push run .* passed CI gate.*run 41: GitHub API request failed with 502/);
});

test("the release candidate reuses main CI through the CI gate verdict", () => {
  const workflow = fs.readFileSync(path.join(repoRoot, ".github/workflows/release.yml"), "utf8").replaceAll("\r\n", "\n");
  const job = workflow.match(/^  verify-candidate-source:\n((?:    .*\n|\n)+)/m)?.[1];
  assert.ok(job, "release.yml has no verify-candidate-source job");
  assert.match(job, /^    permissions:\n      actions: read\n      contents: read\n/m);
  assert.match(job, /^          GH_TOKEN: \$\{\{ github\.token \}\}$/m);
  assert.match(job, /^          node npm\/release\/verify-candidate-ci\.mjs --repository "\$GITHUB_REPOSITORY" --sha "\$GITHUB_SHA"$/m);
  assert.doesNotMatch(job, /status=success|\.conclusion == "success"/, "the run's own conclusion is not the verdict");
});
