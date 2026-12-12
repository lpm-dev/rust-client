#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

import { NIGHTLY_PACKAGES } from "./nightly-release-state.mjs";

const NIGHTLY_VERSION_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.0-nightly\.(\d{8})\.([1-9]\d*)\.([0-9a-f]{7}|g0\d{6})$/;

/**
 * Returns the published nightlies that a later Release run built than the
 * one that built `version`, newest first. A nightly version carries its
 * Release run number, which only grows, so publishing `version` after any of
 * them would put users back on older code. That can happen when an older
 * run's failed jobs are rerun after a newer run published.
 *
 * `npmVersions` holds every nightly package's `nightly` dist-tag; it must
 * name each one, and each must be a nightly version. `releaseTags` are the
 * tags of published GitHub releases; tags that aren't nightly versions are
 * ignored.
 */
export function newerPublishedNightlies({ version, npmVersions, releaseTags }) {
  const own = runNumber(version, `nightly ${version}`);
  const packages = Object.keys(npmVersions ?? {}).sort();
  if (packages.join("\n") !== [...NIGHTLY_PACKAGES].sort().join("\n")) {
    throw new Error("npm dist-tags must be given for every nightly package");
  }
  const published = new Set();
  for (const name of packages) {
    published.add(npmVersions[name]);
    runNumber(npmVersions[name], `${name}@nightly`);
  }
  for (const tag of releaseTags) {
    if (typeof tag === "string" && tag.startsWith("v") && NIGHTLY_VERSION_PATTERN.test(tag.slice(1))) {
      published.add(tag.slice(1));
    }
  }
  return [...published]
    .filter((candidate) => runNumber(candidate, candidate) > own)
    .sort((left, right) => runNumber(right, right) - runNumber(left, left));
}

function runNumber(version, label) {
  const match = typeof version === "string" ? NIGHTLY_VERSION_PATTERN.exec(version) : null;
  if (!match) throw new Error(`${label} is not a nightly version`);
  return Number(match[4]);
}

function npmNightly(name) {
  const output = execFileSync("npm", ["view", name, "dist-tags.nightly", "--json", "--prefer-online"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  });
  return parseDistTag(name, output);
}

/** npm 10 prints one field as a JSON string, npm 11 as a one-item list. */
export function parseDistTag(name, output) {
  let value = output.trim() === "" ? undefined : JSON.parse(output);
  if (Array.isArray(value) && value.length === 1) [value] = value;
  if (typeof value !== "string" || value === "") throw new Error(`${name} has no nightly dist-tag`);
  return value;
}

async function publishedReleaseTags(repository, token) {
  const response = await fetch(`https://api.github.com/repos/${repository}/releases?per_page=100`, {
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!response.ok) throw new Error(`listing releases failed: ${response.status} ${await response.text()}`);
  const releases = await response.json();
  if (!Array.isArray(releases)) throw new Error("the releases response is not a list");
  return releases.filter((release) => release?.draft === false).map((release) => release.tag_name);
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 2) {
    const name = argv[index];
    const value = argv[index + 1];
    if (!name?.startsWith("--") || value === undefined) throw new Error("invalid arguments");
    options[name.slice(2)] = value;
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(options.repository ?? "")) throw new Error("--repository must be OWNER/NAME");
  if (!options.version) throw new Error("--version is required");
  return options;
}

async function main() {
  const { repository, version } = parseArguments(process.argv.slice(2));
  const newer = newerPublishedNightlies({
    version,
    npmVersions: Object.fromEntries(NIGHTLY_PACKAGES.map((name) => [name, npmNightly(name)])),
    releaseTags: await publishedReleaseTags(repository, process.env.GH_TOKEN),
  });
  if (newer.length > 0) {
    console.error(
      `::error::Nightly v${version} is older than the published nightly v${newer[0]}; a later Release run built that one, so this run must not publish.`,
    );
    process.exitCode = 1;
    return;
  }
  console.log(`No published nightly is newer than v${version}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(`::error::Could not check that nightly publication stays in order: ${error.message}`);
    process.exitCode = 1;
  });
}
