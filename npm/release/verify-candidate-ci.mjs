#!/usr/bin/env node

import { pathToFileURL } from "node:url";

const SHA_PATTERN = /^[0-9a-f]{40}$/;
const CI_WORKFLOW_PATH = ".github/workflows/ci.yml";
// The verdict the merge queue requires. A run can pass it and still conclude
// failure: GitHub fails a run when one of its jobs found no runner, even after
// that job's retry in the same run passed and the gate accepted it.
const GATE = "CI gate";

/**
 * Returns the ID of a completed push run of this repository's CI workflow on
 * `main` for `sha` whose CI gate, in the attempt the run record names, passed
 * for that commit, and throws when there is none.
 */
export function candidateCiRun({ repository, sha, runs, jobsByRun }) {
  validateInputs({ repository, sha });
  if (!Array.isArray(runs)) throw new Error("CI runs response is invalid");
  const verified = runs.find(
    run => verifiesCommit(run, { repository, sha }) && gatePassed(jobsByRun.get(run.id), sha),
  );
  if (!verified) {
    throw new Error(`no push run of ${CI_WORKFLOW_PATH} on main passed ${GATE} for ${sha}`);
  }
  return verified.id;
}

function verifiesCommit(run, { repository, sha }) {
  return (
    run?.path === CI_WORKFLOW_PATH &&
    run.event === "push" &&
    run.head_branch === "main" &&
    run.head_sha === sha &&
    Number.isSafeInteger(run.run_attempt) &&
    run.run_attempt > 0 &&
    run.status === "completed" &&
    run.repository?.full_name === repository &&
    run.head_repository?.full_name === repository
  );
}

function gatePassed(jobs, sha) {
  const gates = (Array.isArray(jobs) ? jobs : []).filter(job => job?.name === GATE);
  return (
    gates.length === 1 &&
    gates[0].status === "completed" &&
    gates[0].conclusion === "success" &&
    gates[0].head_sha === sha
  );
}

export async function resolveCandidateCi({ repository, sha, token, fetchImpl = fetch }) {
  validateInputs({ repository, sha });
  if (!token) throw new Error("GH_TOKEN is required");
  const base = `https://api.github.com/repos/${repository}`;
  const runs = await githubCollection(fetchImpl, token, `${base}/actions/workflows/ci.yml/runs`, "workflow_runs", {
    branch: "main",
    event: "push",
    head_sha: sha,
  });
  // The jobs of the attempt the run record describes: a rerun started after the
  // run was read must not answer for it.
  const jobsByRun = new Map();
  const unreadable = [];
  for (const run of runs.filter(run => verifiesCommit(run, { repository, sha }))) {
    try {
      const jobs = await githubCollection(
        fetchImpl,
        token,
        `${base}/actions/runs/${run.id}/attempts/${run.run_attempt}/jobs`,
        "jobs",
        {},
      );
      jobsByRun.set(run.id, jobs);
      if (gatePassed(jobs, sha)) break;
    } catch (error) {
      unreadable.push(`run ${run.id}: ${error.message}`);
    }
  }
  try {
    return candidateCiRun({ repository, sha, runs, jobsByRun });
  } catch (error) {
    if (unreadable.length === 0) throw error;
    throw new Error(`${error.message}; could not read ${unreadable.join("; ")}`);
  }
}

function validateInputs({ repository, sha }) {
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "")) {
    throw new Error("invalid GitHub repository");
  }
  if (!SHA_PATTERN.test(sha ?? "")) throw new Error("invalid candidate commit SHA");
}

async function githubCollection(fetchImpl, token, endpoint, key, query) {
  const page = async number => {
    const url = new URL(endpoint);
    for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    url.searchParams.set("per_page", "100");
    url.searchParams.set("page", String(number));
    return githubJson(fetchImpl, token, url.href);
  };
  const first = await page(1);
  if (!Array.isArray(first?.[key]) || !Number.isSafeInteger(first.total_count)) {
    throw new Error(`GitHub returned an invalid ${key} response`);
  }
  const values = [...first[key]];
  for (let number = 2; number <= Math.ceil(first.total_count / 100); number += 1) {
    const response = await page(number);
    if (!Array.isArray(response?.[key])) throw new Error(`GitHub returned an invalid ${key} page`);
    values.push(...response[key]);
  }
  if (values.length !== first.total_count) throw new Error(`GitHub ${key} pagination is incomplete`);
  return values;
}

async function githubJson(fetchImpl, token, endpoint) {
  const response = await fetchImpl(endpoint, {
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "User-Agent": "lpm-release-candidate-ci",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!response.ok) throw new Error(`GitHub API request failed with ${response.status}: ${endpoint}`);
  return response.json();
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 2) {
    const name = argv[index];
    const value = argv[index + 1];
    if (!name?.startsWith("--") || value === undefined) throw new Error("invalid arguments");
    options[name.slice(2)] = value;
  }
  return options;
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const runId = await resolveCandidateCi({
    repository: options.repository,
    sha: options.sha,
    token: process.env.GH_TOKEN,
  });
  console.log(`Reusing main CI verification for ${options.sha}: run ${runId} passed ${GATE}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    console.error(`::error::The exact candidate commit must pass main CI before release construction starts: ${error.message}`);
    process.exitCode = 1;
  });
}
