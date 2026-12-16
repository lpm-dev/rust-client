#!/usr/bin/env node

import { pathToFileURL } from "node:url";
import { validateNightlyVersion } from "./nightly-release-state.mjs";

// GitHub runs short of macOS arm64 runners in the US working day, and a job
// that finds none fails the nightly; in the UK night that rarely happens.
export const QUIET_HOURS = Object.freeze({ start: 2, end: 8 });

const API = "https://api.github.com";
const RELEASE_WORKFLOW = "release.yml";
const RETRY_WORKFLOW = "release-runner-retry.yml";
const METADATA_JOB = "Resolve release metadata";
const TOKEN_ACTOR = "github-actions[bot]";
// release.yml's run-name for a nightly full run; nightlies started by its
// old schedule were titled just "Release".
const NIGHTLY_TITLE = /^Release nightly full\b/;
const FIND_RUN_SECONDS = 120;
const FIND_RUN_POLL_SECONDS = 10;

function isNightly(run) {
  return run?.event === "schedule" || NIGHTLY_TITLE.test(run?.display_title ?? "");
}

const HOUR = 60 * 60 * 1000;

// A catch-up just before 02:00 must not double up with the next quiet window.
function attemptCutoff(now) {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), QUIET_HOURS.start);
  const start = now < today ? today - 24 * HOUR : today;
  return Math.min(start, now - 6 * HOUR);
}

export async function publishedNightly(repository, version, read = call) {
  validateNightlyVersion(version);
  const latest = await read("GET", `repos/${repository}/releases/tags/v${version}`);
  if (latest.tag_name !== `v${version}` || latest.prerelease !== true || latest.draft !== false ||
      !Number.isFinite(Date.parse(latest.published_at))) {
    throw new Error("Missing published nightly");
  }
  return latest;
}

function hours() {
  const pad = (hour) => String(hour).padStart(2, "0");
  return `${pad(QUIET_HOURS.start)}:00–${pad(QUIET_HOURS.end)}:00 UTC`;
}

/**
 * Whether a nightly run is tonight's nightly: it is still going, or it
 * built, or it failed. One that finished having decided there was nothing
 * new to publish doesn't count, so a later merge still gets a nightly.
 */
export function nightlyCounts(run, jobs) {
  if (run.status !== "completed") return true;
  const metadata = jobs.find((job) => job.name === METADATA_JOB);
  if (metadata?.conclusion !== "success") return true;
  return jobs.some((job) => job !== metadata && job.conclusion !== "skipped");
}

export function decide({ now, runs, jobsByRun, changed, publishedAt }) {
  if (!changed) return { start: false, reason: "The published nightly already covers main." };
  const hour = now.getUTCHours();
  const overdue = now - publishedAt >= 24 * HOUR;
  if (!overdue && (hour < QUIET_HOURS.start || hour >= QUIET_HOURS.end)) {
    return { start: false, reason: `It is outside ${hours()}.` };
  }
  const tonight = attemptCutoff(now);
  for (const run of runs.filter(isNightly)) {
    if (run.status !== "completed") {
      return { start: false, reason: `Nightly run ${run.id} is still going.` };
    }
    if (Date.parse(run.created_at) >= tonight && nightlyCounts(run, jobsByRun.get(run.id) ?? [])) {
      return { start: false, reason: `Tonight's nightly already ran: run ${run.id}.` };
    }
  }
  return { start: true, reason: overdue ? "Catching up the overdue nightly." : "No nightly has run tonight." };
}

/** The nightly run a dispatch made by this workflow's token at `since` started. */
export function dispatchedRun(runs, since) {
  return runs
    .filter(
      (run) =>
        NIGHTLY_TITLE.test(run.display_title ?? "") &&
        run.triggering_actor?.login === TOKEN_ACTOR &&
        Date.parse(run.created_at) >= since.getTime(),
    )
    .sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))[0];
}

const pause = (seconds) => new Promise((resolve) => setTimeout(resolve, seconds * 1000));

/**
 * Calls the GitHub API. Reads outlast a few server errors and dropped
 * connections; writes are sent once, since a replayed dispatch could start a
 * second nightly.
 */
async function call(method, path, body) {
  const tries = method === "GET" ? 3 : 1;
  for (let attempt = 1; ; attempt++) {
    let response;
    try {
      response = await fetch(`${API}/${path}`, {
        method,
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${process.env.GH_TOKEN}`,
          "X-GitHub-Api-Version": "2022-11-28",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (error) {
      if (attempt >= tries) throw new Error(`${method} ${path} failed: ${error.message}`);
      await pause(5 * attempt);
      continue;
    }
    const text = await response.text();
    if (response.ok) return text.trim() === "" ? {} : JSON.parse(text);
    const transient = response.status >= 500 || response.status === 429;
    if (!transient || attempt >= tries) throw new Error(`${method} ${path} failed: ${response.status} ${text}`);
    await pause(5 * attempt);
  }
}

async function jobsOf(repository, runId) {
  const jobs = [];
  for (let page = 1; ; page++) {
    const { jobs: batch } = await call("GET", `repos/${repository}/actions/runs/${runId}/jobs?filter=latest&per_page=100&page=${page}`);
    jobs.push(...batch);
    if (batch.length < 100) return jobs;
  }
}

async function main() {
  const repository = process.argv[2] === "--repository" ? process.argv[3] : undefined;
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository ?? "")) throw new Error("usage: nightly-schedule.mjs --repository OWNER/NAME");

  const now = new Date();
  const { workflow_runs: runs } = await call(
    "GET",
    `repos/${repository}/actions/workflows/${RELEASE_WORKFLOW}/runs?branch=main&per_page=30`,
  );
  // GitHub publishes before npm. Only the wrapper tag confirms both shipped.
  const tags = await fetch("https://registry.npmjs.org/-/package/@lpm-registry%2fcli/dist-tags", {
    signal: AbortSignal.timeout(30_000),
  });
  if (!tags.ok) throw new Error(`Could not read the npm nightly tag: ${tags.status}`);
  const latest = await publishedNightly(repository, (await tags.json()).nightly);
  const publishedAt = new Date(latest.published_at);
  const comparison = await call("GET", `repos/${repository}/compare/${latest.tag_name}...main?per_page=1`);
  if (!["ahead", "identical"].includes(comparison.status)) throw new Error("The previous nightly is not on main");
  const changed = comparison.status === "ahead";
  const tonight = attemptCutoff(now);
  const jobsByRun = new Map();
  for (const run of runs.filter((each) => isNightly(each) && each.status === "completed" && Date.parse(each.created_at) >= tonight)) {
    jobsByRun.set(run.id, await jobsOf(repository, run.id));
  }

  if (changed && now - publishedAt >= 36 * HOUR) {
    console.log("::warning::The nightly is over 36 hours old and main has advanced.");
  }
  const decision = decide({ now, runs, jobsByRun, changed, publishedAt });
  console.log(decision.reason);
  if (!decision.start) return;

  // Dispatch requests are sent once: a replay could start a second nightly.
  const since = new Date(Date.now() - 5000);
  await call("POST", `repos/${repository}/actions/workflows/${RELEASE_WORKFLOW}/dispatches`, {
    ref: "main",
    inputs: { channel: "nightly", mode: "full" },
  });
  console.log("Started tonight's nightly.");

  // GitHub may not start workflow_run workflows for a run this token
  // started, so the runner retry is started by hand for it.
  for (let waited = 0; waited < FIND_RUN_SECONDS; waited += FIND_RUN_POLL_SECONDS) {
    await pause(FIND_RUN_POLL_SECONDS);
    const { workflow_runs: recent } = await call(
      "GET",
      `repos/${repository}/actions/workflows/${RELEASE_WORKFLOW}/runs?branch=main&event=workflow_dispatch&per_page=10`,
    );
    const started = dispatchedRun(recent, since);
    if (started) {
      await call("POST", `repos/${repository}/actions/workflows/${RETRY_WORKFLOW}/dispatches`, {
        ref: "main",
        inputs: { run_id: String(started.id) },
      });
      console.log(`The runner retry watches nightly run ${started.id}.`);
      return;
    }
  }
  console.log(`::warning::The nightly started, but its run didn't show within ${FIND_RUN_SECONDS} seconds, so the runner retry wasn't started for it.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`::error::${error.message}`);
    process.exitCode = 1;
  });
}
