#!/usr/bin/env node

/**
 * Multi-fixture install benchmark harness for LPM and reference package managers.
 *
 * LINUX BENCHMARK ENVIRONMENT NOTE:
 * Never run this harness with `--work-dir`, `--output`, or `TMPDIR` on a
 * host-shared VM mount (such as macOS OrbStack/Docker `/Users/...` VirtioFS or
 * FUSE bind mounts). VirtioFS crosses the guest-kernel <-> host boundary on
 * every syscall (`open`, `stat`, `lstat`, `symlink`, `flock`, `readdir`),
 * adding 5x-20x artificial I/O latency, altering Linux-native `FICLONE` /
 * `copy_file_range` / hardlink behavior, and asymmetrically skewing manager
 * rankings.
 *
 * Always place `--work-dir` (and isolated HOME/store/cache directories) on a
 * native Linux filesystem inside the VM or Linux host (`/tmp`, `/var/tmp`, or a
 * dedicated native `ext4`, `btrfs`, or `xfs` volume), and install GNU
 * `/usr/bin/time` (`apt-get install -y time`) so Linux Peak RSS is recorded.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const firewallToken = process.env.LPM_TOKEN;
delete process.env.LPM_TOKEN;

const repoRoot = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
const DEFAULT_FIXTURE_DIR = path.join(repoRoot, 'bench/audit-fixtures/t3-install');

const MANAGER_ORDER_SCHEME = 'shuffle-reverse-pairs-v1';

const ALL_SCENARIOS = [
  {
    id: 'first-install',
    title: 'First install, ever',
    state: 'no cache · no lockfile · no node_modules',
  },
  {
    id: 'fresh-checkout-warm-cache',
    title: 'Fresh checkout, warm cache',
    state: 'no lockfile · warm dependency cache · no node_modules',
  },
  {
    id: 'stale-cache-warm',
    title: 'Cache two hours old',
    state: 'no lockfile · warm cache written --stale-age-secs ago, by each manager’s own clocks · no node_modules',
  },
  {
    id: 'expired-metadata-warm',
    title: 'Expired metadata, warm store',
    state: 'no lockfile · registry metadata expired by each manager\u2019s own clock · warm package store · no node_modules',
  },
  {
    id: 'ci-cold-cache',
    title: 'CI without a cache',
    state: 'lockfile · cold dependency cache · no node_modules',
  },
  {
    id: 'ci-warm-cache',
    title: 'CI with a warm cache',
    state: 'lockfile · warm dependency cache · no node_modules',
  },
  {
    id: 'installed-cache-gone',
    title: 'node_modules there, cache gone',
    state: 'lockfile · node_modules present · cold dependency cache',
  },
  {
    id: 'up-to-date',
    title: 'Everything already up to date',
    state: 'lockfile · warm dependency cache · node_modules present',
  },
];

const DEFAULT_SCENARIO_IDS = [
  'first-install',
  'fresh-checkout-warm-cache',
  'ci-cold-cache',
  'ci-warm-cache',
  'installed-cache-gone',
  'up-to-date',
];

const SCENARIOS_BY_ID = new Map(ALL_SCENARIOS.map((scenario) => [scenario.id, scenario]));
const DEFAULT_SCENARIOS = DEFAULT_SCENARIO_IDS.map((id) => SCENARIOS_BY_ID.get(id));

const SUPPORTED_MANAGERS = ['lpm', 'lpm-monitor', 'bun', 'pnpm', 'npm', 'aube', 'nub', 'deno', 'vlt', 'upm', 'yarn'];
const MIN_RELEASE_AGE_MANAGERS = new Set([
  'lpm',
  'lpm-monitor',
  'bun',
  'pnpm',
  'npm',
  'nub',
  'deno',
  'upm',
  'yarn',
]);
const DEFAULT_MANAGERS = ['lpm', 'bun'];
const PROJECT_INSTALL_LIFECYCLE_SCRIPTS = [
  'pnpm:devPreinstall',
  'preinstall',
  'install',
  'postinstall',
  'preprepare',
  'prepare',
  'postprepare',
];
const FIXTURE_SKIP_DIRS = new Set(['node_modules', '.git', '.lpm', '.yarn', '.pnpm-store']);
const ALL_LOCKFILE_NAMES = new Set([
  'lpm.lock',
  'lpm.lockb',
  'bun.lock',
  'bun.lockb',
  'pnpm-lock.yaml',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'aube-lock.yaml',
  'nub.lock',
  'deno.lock',
  'vlt-lock.json',
  'upm.lock',
  'yarn.lock',
]);
const HOST_SHARED_LINUX_FS_RE = /^(virtiofs|fuse\.virtiofs|osxfs|fuse\.osxfs|9p|vboxsf|vmhgfs|prl_fs)$/i;

class PreparationError extends Error {}
const BUN_MANIFEST_HEADER_PREFIX = '#!/usr/bin/env bun\nbun-npm-manifest-cache-v';
// Bun manifest cache formats whose layout the harness knows. The 49-byte
// header and 16 bytes of registry fields are padded to 72; the 120-byte
// package record follows, holding the manifest's absolute expiry (u32 seconds,
// little endian) at its offset 24; then seven arrays, each after a u64 length.
// A file shorter than that fixed part can't be read.
const BUN_MANIFEST_FORMATS = new Map([
  ['0.0.7', { expiryOffset: 96, minBytes: 72 + 120 + 7 * 8 }],
  ['0.0.8', { expiryOffset: 96, minBytes: 72 + 120 + 7 * 8 }],
]);
// LPM metadata cache formats whose file mtime is the entry's expiry instant:
// the format line, then the freshness in seconds, the ETag, a 32-digit hex
// content id, and the payload.
const LPM_METADATA_HEADER_PREFIX = 'LPM-MD-V';
const LPM_METADATA_CACHE_HEADERS = new Set(['LPM-MD-V9']);
// The lifetime in seconds, then optionally the Unix second the registry last
// validated the entry (zero: stale answers forbidden).
const LPM_METADATA_FRESHNESS_LINE = /^\d{1,20}( \d{10})?$/;
const LPM_METADATA_ETAG_LINE_CAP = 8 * 1024;
// A safety margin for the expired row under a minimum release age: metadata
// younger than both the cooldown and a day may count as fresh there, so the
// row goes past the earlier of the two whether or not this LPM build does that.
const LPM_RELEASE_AGE_FRESHNESS_CAP_SECS = 86_400;
const LPM_VERDICT_CACHE_VERSION = 3;
const LPM_LINK_META_FILENAME = '.lpm-link-meta.json';
// pnpm reuses a metadata mirror written after its release-age cutoff, which
// the fixture's own pnpm config can move (`minimumReleaseAge`, `referenceTime`).
// A mirror dated this early is behind any cutoff.
const PNPM_EXPIRED_MIRROR_SECS = 1;
// pnpm 12's mirror directories (`metadata`, `metadata-pnpr`, `metadata-full`,
// `metadata-full-filtered`, also under `metadata-private/<id>/`); release
// records (`metadata-pnpr-records`) have no expiry. Each mirror is a
// `<name>.jsonl` file that starts with the format id; pnpm writes it through a
// `.tmp` file first.
const PNPM_METADATA_MIRROR_DIR = /^metadata(-pnpr|-full(-filtered)?)?$/;
const PNPM_MIRROR_FORMAT_ID = 'pnpm-meta-v1 ';
const NPM_HTTP_CACHE_KEY_PREFIX = 'make-fetch-happen:request-cache:';
const NPM_RELEASE_AGE_PROBE_ARGS = ['install', '--dry-run', '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
  '--min-release-age', '1'];
// Managers whose metadata freshness clocks the harness can move.
const CACHE_CLOCK_MANAGERS = new Set(['lpm', 'bun', 'pnpm', 'npm']);
const CACHE_AGE_SCENARIOS = new Set(['stale-cache-warm', 'expired-metadata-warm']);
const DEFAULT_LOAD_WAIT_SECS = 180;
const LOAD_POLL_MS = 5_000;
const DEFAULT_SETTLE_MS = 500;

const SCENARIO_POSITIONS = new Map(ALL_SCENARIOS.map(({ id }, index) => [id, index]));
const argv = parseArgs(process.argv.slice(2));
const lpmFirewallMode = parseFirewallMode(argv.lpmFirewall);
const minReleaseAge = parseMinReleaseAge(argv.minReleaseAge);
const lpmReleaseAgePolicy = parseReleaseAgePolicy(argv.lpmReleaseAgePolicy, minReleaseAge);
const lpmNoEngineStrict = Boolean(argv.lpmNoEngineStrict);
const stripProjectScripts = !argv.keepProjectScripts;
const staleAgeSecs = positiveInteger(argv.staleAgeSecs ?? '7200', '--stale-age-secs');
const settleMs = nonNegativeInteger(argv.settleMs ?? String(DEFAULT_SETTLE_MS), '--settle-ms');
const verifyModules = parseVerifyModules(argv.verifyModule);
const SCENARIOS = parseScenarioList(argv.scenarios);
const lpmBin = path.resolve(argv.lpmBin ?? path.join(repoRoot, 'target/release/lpm-rs'));
const binaryOverrides = argv.managerBins
  ? JSON.parse(fs.readFileSync(path.resolve(argv.managerBins), 'utf8'))
  : {};

if (argv.help) {
  printHelp();
  process.exit(0);
}

if (argv.selfTest) {
  selfTest();
  process.exit(0);
}

const managers = parseManagerList(argv.managers ?? DEFAULT_MANAGERS.join(','));
// A manager with no supported cell runs no install, so its release-age support doesn't matter.
const measuredManagers = managers.filter((manager) => hasSupportedCell(manager));
validateMinReleaseAgeManagers(measuredManagers, minReleaseAge);
const timingManagers = managers.filter(isLpmManager);
if (!managers.includes('lpm')) {
  throw new Error('--managers must include lpm because the harness records LPM timing diagnostics');
}
const samples = positiveInteger(argv.samples ?? '10', '--samples');
const timingSamples = nonNegativeInteger(argv.timingSamples ?? '3', '--timing-samples');
const fixtureDir = path.resolve(argv.fixture ?? DEFAULT_FIXTURE_DIR);
const packageJsonPath = path.join(fixtureDir, 'package.json');
const outputDir = path.resolve(
  argv.output ?? path.join(os.tmpdir(), `lpm-t3-six-${new Date().toISOString().replaceAll(/[:.]/g, '-')}`),
);
const keepWork = Boolean(argv.keepWork);
const resume = Boolean(argv.resume);
const timeoutMs = positiveInteger(argv.timeoutMs ?? '600000', '--timeout-ms');

requireFile(lpmBin, 'LPM binary');
assertManagersHonorMinReleaseAge(measuredManagers, minReleaseAge);
const filesystemSync = process.platform === 'win32' ? 'none' : 'sync';
if (filesystemSync === 'sync') commandPath('sync');
requireFile(packageJsonPath, 'fixture package.json');
if (fs.existsSync(outputDir) && !resume) {
  throw new Error(`output already exists: ${outputDir}`);
}
const previousPlan = resume ? JSON.parse(fs.readFileSync(path.join(outputDir, 'plan.json'), 'utf8')) : null;
// A resumed run keeps the orders it was planned with.
const orderSeed = argv.orderSeed ?? previousPlan?.order_seed ?? newOrderSeed();
if (resume && fs.existsSync(path.join(outputDir, 'summary.json'))) throw new Error('run already complete');

const fixturePackageJson = fs.readFileSync(packageJsonPath);
const fixtureInspection = inspectFixture(fixtureDir, { stripProjectScripts });
const workspaceDir = argv.workDir ? path.resolve(argv.workDir) : path.join(outputDir, 'work');
if (fs.existsSync(workspaceDir) && !resume) throw new Error(`work directory already exists: ${workspaceDir}`);
const artifactDir = path.join(outputDir, 'artifacts');
const workFilesystem = detectFilesystemType(workspaceDir);

if (process.platform === 'linux' && workFilesystem && isHostSharedLinuxFilesystem(workFilesystem)) {
  console.warn(
    `WARNING: work directory ${workspaceDir} is on host-shared VM filesystem "${workFilesystem}". ` +
      'VirtioFS/FUSE mounts distort Linux syscall latency and reflink/hardlink behavior. ' +
      'Pass --work-dir /tmp/... (or another native ext4/btrfs/xfs path) for valid Linux benchmarks.',
  );
}

const managerInfo = Object.fromEntries(
  managers.map((manager) => [manager, describeManager(manager)]),
);

const isDefaultT3Fixture = path.resolve(fixtureDir) === path.resolve(DEFAULT_FIXTURE_DIR);
const metadata = {
  created_at: new Date().toISOString(),
  samples,
  timing_samples: timingSamples,
  managers,
  work_directory: workspaceDir,
  work_filesystem: workFilesystem,
  command_line: process.argv.slice(2),
  repository_commit: spawnSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).stdout.trim(),
  harness_sha256: sha256(fs.readFileSync(fileURLToPath(import.meta.url))),
  statistics: 'Median averages the two middle samples for even counts. p95 uses nearest rank; with 10 samples it is the maximum.',
  policy:
    (minReleaseAge
      ? `Explicit min-release-age override: ${minReleaseAge.raw} (${minReleaseAge.seconds}s; LPM policy: ${lpmReleaseAgePolicy}).`
      : 'Product security and release-age defaults.') +
    ' Lifecycle scripts disabled. Direct npm registry. Yarn node-modules linker.' +
    ' pnpm runs the selected binary (manage-package-manager-versions=false).' +
    (lpmFirewallMode ? ` LPM firewall override: ${lpmFirewallMode}.` : '') +
    (lpmNoEngineStrict
      ? ' Engine checks warning-only: LPM --no-engine-strict, pnpm engine-strict=false, npm npm_config_engine_strict=false.'
      : '') +
    (managers.includes('lpm-monitor') ? ' lpm-monitor uses the same binary with monitor mode and an independent home/cache.' : ''),
  lpm_firewall_override: lpmFirewallMode,
  lpm_no_engine_strict: lpmNoEngineStrict || undefined,
  min_release_age: minReleaseAge ?? undefined,
  lpm_release_age_policy: lpmReleaseAgePolicy ?? undefined,
  stale_age_secs: SCENARIOS.some((scenario) => CACHE_AGE_SCENARIOS.has(scenario.id)) ? staleAgeSecs : undefined,
  // Set once the run passes its other checks; see the load guard below.
  load_average_at_start: null,
  load_guard: null,
  staging: filesystemSync === 'sync'
    ? `per manager: stage, sync, settle ${settleMs} ms, measure, remove`
    : `per manager: stage, settle ${settleMs} ms, measure, remove (no filesystem sync on Windows)`,
  verify_modules: verifyModules.length > 0 ? verifyModules : undefined,
  manager_order: MANAGER_ORDER_SCHEME,
  order_seed: orderSeed,
  firewall_validation: managers.some((manager) => ['monitor', 'enforce'].includes(firewallModeFor(manager)))
    ? 'successful-verdicts-and-preparation-v1' : undefined,
  scenarios: SCENARIOS,
  fixture: {
    directory: fixtureDir,
    ...(isDefaultT3Fixture
      ? {
          upstream_url: 'https://github.com/oven-sh/bun/tree/main/bench/install',
          upstream_commit: '9dd73746c7b51b6450bb675ce2abcf86a0ae076f',
        }
      : {}),
    package_json_sha256: sha256(fixturePackageJson),
    fixture_tree_sha256: fixtureInspection.tree_sha256,
    workspace_packages: fixtureInspection.workspace_packages,
    stripped_project_scripts: fixtureInspection.stripped_project_scripts,
    package_json: JSON.parse(fixturePackageJson),
  },
  manager_info: managerInfo,
  lpm: managerInfo.lpm,
  bun: managerInfo.bun,
  pnpm: managerInfo.pnpm,
  npm: managerInfo.npm,
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  os_release: os.release(),
  cpu: os.cpus()[0]?.model,
  total_memory_bytes: os.totalmem(),
  timeout_ms: timeoutMs,
  lpm_npm_fanout_override: process.env.LPM_NPM_FANOUT,
  timing_scope:
    'scored wall/RSS samples omit timing instrumentation; separate LPM-only diagnostics use --timing with trace detail',
  script_policy: stripProjectScripts
    ? 'install scripts disabled for every manager (LPM --policy=deny + staged project install lifecycle scripts stripped)'
    : 'dependency install scripts disabled for every manager (staged project lifecycle scripts kept)',
  state_mapping: {
    lpm_cache: 'LPM_HOME/cache (ephemeral metadata)',
    lpm_store: 'LPM_HOME/store (content store backing V2 node_modules symlinks)',
    bun_cache: 'BUN_INSTALL_CACHE_DIR',
    pnpm_cache: 'isolated pnpm content-addressable store',
    npm_cache: 'isolated npm _cacache',
    pnpm_metadata: 'XDG_CACHE_HOME/pnpm, cleared together with the content store',
    aube_cache: 'AUBE_CACHE_DIR and AUBE_STORE_DIR',
    nub_cache: 'XDG_CACHE_HOME/nub/pm and XDG_DATA_HOME/nub/store; runtime cache retained',
    deno_cache: 'DENO_DIR/npm',
    vlt_cache: 'explicit isolated --cache',
    upm_cache: 'explicit isolated --store; runtime compile cache retained',
    yarn_cache: 'YARN_GLOBAL_FOLDER; node-modules linker',
    installed_cache_gone:
      'clear each manager dependency cache; preserve LPM_HOME/store because V2 node_modules links target it',
    stale_cache_warm:
      'preserve warm cache/store, remove lockfiles and all node_modules, and move every cache timestamp back by --stale-age-secs, as if the cache had been written that long ago: file times, LPM metadata expiry mtimes, monitor verdict expiries and store link use times, Bun manifest expiry fields, pnpm metadata mirror mtimes, npm cache entry times with Date and Expires; each manager then applies its own freshness rules; managers whose clocks the harness does not model are recorded as unsupported without being seeded',
    expired_metadata_warm:
      'preserve warm cache/store, remove lockfiles and all node_modules, and expire registry metadata by each manager\u2019s own clock: LPM metadata file mtimes (its expiry instant, with a release-age safety margin) and monitor verdict expiries, Bun manifest expiry fields, pnpm metadata mirror mtimes (dated 1970, before any release-age cutoff), npm registry document times past the freshness lifetime npm computes; package tarballs keep their times; managers whose clocks the harness does not model are recorded as unsupported without being seeded',
  },
};
if (resume) assertResumeCompatible(previousPlan, metadata);
metadata.load_guard = awaitQuietMachine(argv);
metadata.load_average_at_start = currentLoadAverage();
if (resume) for (const manager of managers) drainManagerWorkers(manager);
fs.mkdirSync(workspaceDir, { recursive: true });
fs.mkdirSync(artifactDir, { recursive: true });
const rows = resume ? readPartialRows('rows.partial.json', true) : [];
const timingRows = resume ? readPartialRows('timing-rows.partial.json') : [];
const completed = completedCells(rows, managers, samples);
const completedTiming = completedCells(timingRows, timingManagers, timingSamples);
if (resume) {
  const id = `resume-${Date.now()}`;
  writeJson(path.join(outputDir, `${id}.json`), { ...metadata, completed_rows: rows.length, completed_timing_rows: timingRows.length });
  fs.copyFileSync(fileURLToPath(import.meta.url), path.join(outputDir, `harness-${id}.mjs`));
} else {
  writeJson(path.join(outputDir, 'plan.json'), metadata);
  fs.copyFileSync(fileURLToPath(import.meta.url), path.join(outputDir, 'harness.mjs'));
  fs.writeFileSync(path.join(outputDir, 'fixture.package.json'), fixturePackageJson);
}

for (let sample = 1; sample <= samples; sample += 1) {
  const scenarioOrder = rotate(SCENARIOS, (sample - 1) % SCENARIOS.length);
  for (const scenario of scenarioOrder) {
    const managerOrder = managerOrderFor(orderSeed, 'scored', sample, scenario.id, managers);
    // Stage each manager right before its run and remove it after. Staging all
    // of them first leaves hundreds of thousands of files live, which on macOS
    // overflows the fixed vnode table and evicts the binaries staged earliest.
    for (const manager of managerOrder) {
      if (completed.has(cellKey(sample, scenario.id, manager))) continue;
      measureScoredCell({ sample, scenario: scenario.id, manager, managerOrder });
    }
  }
  writeJson(path.join(outputDir, 'rows.partial.json'), rows);
}

for (let sample = 1; sample <= timingSamples; sample += 1) {
  const scenarioOrder = rotate(SCENARIOS, (sample - 1) % SCENARIOS.length);
  for (const scenario of scenarioOrder) for (const manager of managerOrderFor(orderSeed, 'timing', sample, scenario.id, timingManagers)) {
    if (completedTiming.has(cellKey(sample, scenario.id, manager))) continue;
    measureTimingCell({ sample, scenario: scenario.id, manager });
  }
  writeJson(path.join(outputDir, 'timing-rows.partial.json'), timingRows);
}

const summary = summarize(rows);
const timingSummary = summarizeTiming(timingRows);
writeJson(path.join(outputDir, 'rows.json'), rows);
writeJson(path.join(outputDir, 'summary.json'), summary);
writeJson(path.join(outputDir, 'timing-rows.json'), timingRows);
writeJson(path.join(outputDir, 'timing-summary.json'), timingSummary);
fs.writeFileSync(
  path.join(outputDir, 'summary.md'),
  renderMarkdown(metadata, summary, timingSummary),
);
fs.rmSync(path.join(outputDir, 'rows.partial.json'), { force: true });
fs.rmSync(path.join(outputDir, 'timing-rows.partial.json'), { force: true });

if (!keepWork) {
  fs.rmSync(workspaceDir, { recursive: true, force: true });
}

console.log(`results: ${outputDir}`);
if (rows.some(countsAsFailure) || timingRows.some(countsAsFailure)) {
  process.exitCode = 1;
}

function measureScoredCell({ sample, scenario, manager, managerOrder }) {
  const comparisonId = `${scenario}:sample-${sample}`;
  const cell = { sample, comparison_id: comparisonId, manager_order: managerOrder.join('-'),
    manager_order_ids: managerOrder, scenario, manager };
  const output = path.join(artifactDir, scenario, manager, `sample-${sample}`);
  const record = (row) => {
    rows.push(row);
    writeJson(path.join(output, 'metrics.json'), row);
    writeJson(path.join(outputDir, 'rows.partial.json'), rows);
  };
  const unsupported = scenarioUnsupportedReason(manager, scenario);
  if (unsupported) {
    record(unsupportedRow(cell, unsupported));
    console.log(`[${scenario} ${manager}] ${sample}/${samples} unsupported: ${unsupported}`);
    return;
  }
  const root = path.join(workspaceDir, `sample-${sample}-${scenario}-${manager}`);
  const prepared = prepareCell({ manager, scenario, root });
  if (prepared.blocked) {
    record({ ...cell, ok: false, phase: 'preparation', error: prepared.blocked,
      verification: { ok: false }, wall_ms: null, max_rss_bytes: null });
    console.log(`[${scenario} ${manager}] ${sample}/${samples} BLOCKED during preparation: ${prepared.blocked}`);
    removeRoot(root);
    return;
  }
  const loadAverageBefore = currentLoadAverage()?.[0] ?? null;
  const result = runInstall({ manager, root, output, measured: true,
    allowUpToDate: ['installed-cache-gone', 'up-to-date'].includes(scenario) });
  const verification = verifyInstalledProject(root);
  const nodeModulesStats = countNodeModulesEntries(projectDir(root));
  record({
    ...cell,
    pair_id: comparisonId,
    pair_order: managerOrder.join('-'),
    setup: prepared.setup,
    load_average_before: loadAverageBefore,
    verification,
    node_modules_stats: nodeModulesStats,
    ...result,
  });
  for (const name of managerLockfileNames(manager)) {
    const lockfile = path.join(projectDir(root), name);
    if (fs.existsSync(lockfile)) fs.copyFileSync(lockfile, path.join(output, name));
  }
  console.log(
    `[${scenario} ${manager}] ${sample}/${samples} ${result.ok && verification.ok ? 'ok' : 'FAIL'} ` +
      `wall=${result.wall_ms}ms rss=${formatMiB(result.max_rss_bytes)} entries=${nodeModulesStats.total_entries} ` +
      `${isLpmManager(manager) ? `resolve=${formatMs(result.resolve_ms)} fetch=${formatMs(result.fetch_ms)} link=${formatMs(result.link_ms)}` : ''}`,
  );
  removeRoot(root);
}

function measureTimingCell({ sample, scenario, manager }) {
  const output = path.join(artifactDir, 'timing', scenario, manager, `sample-${sample}`);
  const record = (row) => {
    timingRows.push(row);
    writeJson(path.join(output, 'metrics.json'), row);
    writeJson(path.join(outputDir, 'timing-rows.partial.json'), timingRows);
  };
  const cell = { sample, scenario, manager };
  const unsupported = scenarioUnsupportedReason(manager, scenario);
  if (unsupported) {
    record(unsupportedRow(cell, unsupported));
    console.log(`[timing ${scenario} ${manager}] ${sample}/${timingSamples} unsupported: ${unsupported}`);
    return;
  }
  const root = path.join(workspaceDir, `timing-${sample}-${scenario}-${manager}`);
  const prepared = prepareCell({ manager, scenario, root });
  if (prepared.blocked) {
    record({ ...cell, ok: false, phase: 'preparation', error: prepared.blocked, verification: { ok: false } });
    console.log(`[timing ${scenario} ${manager}] ${sample}/${timingSamples} BLOCKED during preparation: ${prepared.blocked}`);
    removeRoot(root);
    return;
  }
  const result = runInstall({
    manager,
    root,
    output,
    measured: false,
    timing: true,
    allowUpToDate: ['installed-cache-gone', 'up-to-date'].includes(scenario),
  });
  const verification = verifyInstalledProject(root);
  record({ ...cell, setup: prepared.setup, verification, ...result });
  console.log(
    `[timing ${scenario} ${manager}] ${sample}/${timingSamples} ${result.ok && verification.ok ? 'ok' : 'FAIL'} ` +
      `pipeline=${formatMs(result.pipeline_wall_max_ms)} package=${result.streamed_package ?? 'none'}`,
  );
  removeRoot(root);
}

/** Prepare `root` for `scenario`, then let the machine settle before the run. */
function prepareCell({ manager, scenario, root }) {
  resetInterruptedRoot(root);
  let prepInfo;
  try {
    prepInfo = prepareScenario({ manager, scenario, root });
  } catch (error) {
    if (!(error instanceof PreparationError)) throw error;
    return { blocked: error.message };
  }
  const setup = captureState(manager, root, prepInfo);
  assertScenarioState(manager, scenario, setup);
  const syncFailure = syncFilesystem();
  if (syncFailure) return { blocked: `filesystem sync before measuring failed: ${syncFailure}` };
  if (settleMs > 0) sleepMs(settleMs);
  return { setup };
}

function removeRoot(root) {
  if (!keepWork) fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

// Writeback from the seed install and the previous root's removal otherwise
// lands inside the measured window. Returns why the sync failed, or null.
function syncFilesystem(mode = filesystemSync, run = spawnSync) {
  if (mode === 'none') return null;
  const result = run('sync', [], { encoding: 'utf8', timeout: 60_000 });
  if (result.error) return result.error.message;
  if (result.status !== 0) return `sync exited with ${result.status ?? result.signal}${result.stderr ? `: ${tail(result.stderr)}` : ''}`;
  return null;
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Why the harness can't measure `manager` in `scenario`, or null when it can. */
function scenarioUnsupportedReason(manager, scenario) {
  if (CACHE_AGE_SCENARIOS.has(scenario) && !CACHE_CLOCK_MANAGERS.has(baseManager(manager))) {
    return `the harness doesn't model the clocks ${manager} uses to decide whether cached registry metadata is fresh`;
  }
  return null;
}

function hasSupportedCell(manager, scenarios = SCENARIOS) {
  return scenarios.some((scenario) => scenarioUnsupportedReason(manager, scenario.id) === null);
}

function unsupportedRow(cell, reason) {
  return { ...cell, ok: false, phase: 'unsupported', error: reason,
    verification: { ok: false }, wall_ms: null, max_rss_bytes: null };
}

/** Whether `row` is an attempt that failed, as opposed to a state the harness can't model. */
function countsAsFailure(row) {
  return row.phase !== 'unsupported' && (!row.ok || !row.verification.ok);
}

function prepareScenario({ manager, scenario, root }) {
  createFreshRoot(root);
  if (scenario !== 'first-install') {
    seedInPlace(manager, scenario, root);
  }
  switch (scenario) {
    case 'first-install':
      return {};
    case 'fresh-checkout-warm-cache':
      removeInstallState(root);
      removeLockfiles(manager, projectDir(root));
      return {};
    case 'stale-cache-warm':
      removeInstallState(root);
      removeLockfiles(manager, projectDir(root));
      return blockOnFileError(manager, scenario, () => ageDependencyCache(manager, root, staleAgeSecs));
    case 'expired-metadata-warm':
      removeInstallState(root);
      removeLockfiles(manager, projectDir(root));
      return blockOnFileError(manager, scenario, () => expireDependencyMetadata(manager, root, staleAgeSecs));
    case 'ci-cold-cache':
      removeInstallState(root);
      clearAllDependencyState(manager, root);
      return {};
    case 'ci-warm-cache':
      removeInstallState(root);
      return {};
    case 'installed-cache-gone':
      clearDependencyCache(manager, root);
      return {};
    case 'up-to-date':
      return {};
    default:
      throw new Error(`unknown scenario: ${scenario}`);
  }
}

/** Runs a step that rewrites cache files, blocking the cell rather than ending the run when one can't be read or retimed. */
function blockOnFileError(manager, scenario, step) {
  try {
    return step();
  } catch (error) {
    if (error instanceof PreparationError || typeof error?.code !== 'string') throw error;
    throw new PreparationError(`${manager} ${scenario} couldn't move its cache clocks: ${error.message}`);
  }
}

function assertResumeCompatible(previous, current) {
  for (const key of ['samples', 'timing_samples', 'managers', 'work_directory', 'work_filesystem', 'repository_commit',
    'statistics', 'policy', 'scenarios', 'fixture', 'manager_info', 'node', 'platform', 'os_release',
    'cpu', 'total_memory_bytes', 'timeout_ms', 'lpm_npm_fanout_override', 'lpm_firewall_override',
    'lpm_no_engine_strict', 'min_release_age', 'lpm_release_age_policy', 'stale_age_secs', 'verify_modules',
    'firewall_validation', 'script_policy', 'state_mapping', 'manager_order', 'order_seed', 'staging']) {
    assert.deepEqual(current[key], previous[key], `resume changed ${key}`);
  }
}

function cellKey(sample, scenario, manager) {
  return `${sample}:${scenario}:${manager}`;
}

function completedCells(rows, selectedManagers, sampleCount) {
  const keys = new Set();
  for (const row of rows) {
    assert.ok(Number.isInteger(row.sample) && row.sample >= 1 && row.sample <= sampleCount &&
      SCENARIO_POSITIONS.has(row.scenario) && selectedManagers.includes(row.manager), 'invalid saved cell');
    const key = cellKey(row.sample, row.scenario, row.manager);
    assert.ok(!keys.has(key), `duplicate saved cell: ${key}`);
    keys.add(key);
  }
  return keys;
}

function readPartialRows(name, required = false) {
  const target = path.join(outputDir, name);
  if (required) requireFile(target, 'saved scored rows');
  return fs.existsSync(target) ? JSON.parse(fs.readFileSync(target, 'utf8')) : [];
}

function archivePreparationLogs(root) {
  if (!fs.existsSync(root)) return;
  for (const name of fs.readdirSync(root).filter((entry) => /^preparation-\d+$/.test(entry))) {
    const target = path.join(artifactDir, 'preparation-retries', path.basename(root), `${name}-${crypto.randomUUID()}`);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.cpSync(path.join(root, name), target, { recursive: true });
  }
}

function resetInterruptedRoot(root) {
  if (!fs.existsSync(root)) return;
  if (!resume) throw new Error(`unexpected existing sample directory: ${root}`);
  assert.equal(path.dirname(root), workspaceDir, 'sample root must be directly inside the work directory');
  archivePreparationLogs(root);
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

function seedInPlace(manager, scenario, root) {
  const attempts = 3;
  let lastResult;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    lastResult = runInstall({
      manager,
      root,
      output: path.join(root, `preparation-${attempt}`),
      measured: false,
    });
    if (lastResult.ok && verifyInstalledProject(root).ok) {
      if (lockfilePresent(manager, projectDir(root))) {
        return;
      }
      archivePreparationLogs(root);
      throw new PreparationError(
        `${manager} ${scenario} preparation failed: succeeded without writing expected lockfile (${managerLockfileNames(manager).join(', ')})`,
      );
    }
    archivePreparationLogs(root);
    if (attempt < attempts) {
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      createFreshRoot(root);
    }
  }
  throw new PreparationError(`${manager} ${scenario} preparation failed: ${lastResult?.firewall_validation?.error ?? lastResult?.stderr_tail}`);
}

function createFreshRoot(root) {
  fs.mkdirSync(projectDir(root), { recursive: true });
  fs.mkdirSync(homeDir(root), { recursive: true });
  fs.mkdirSync(lpmHomeDir(root), { recursive: true });
  stageFixture(fixtureDir, projectDir(root), { stripProjectScripts });
  if (lpmReleaseAgePolicy) {
    fs.writeFileSync(
      path.join(lpmHomeDir(root), 'config.toml'),
      `release-age-policy = "${lpmReleaseAgePolicy}"\n`,
    );
  }
}

function stripInstallLifecycleScriptsFromManifest(rawBuffer) {
  let parsed;
  try {
    parsed = JSON.parse(rawBuffer.toString('utf8'));
  } catch {
    return { buffer: rawBuffer, stripped: [] };
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.scripts || typeof parsed.scripts !== 'object') {
    return { buffer: rawBuffer, stripped: [] };
  }
  const stripped = [];
  for (const scriptName of PROJECT_INSTALL_LIFECYCLE_SCRIPTS) {
    if (Object.prototype.hasOwnProperty.call(parsed.scripts, scriptName)) {
      delete parsed.scripts[scriptName];
      stripped.push(scriptName);
    }
  }
  if (stripped.length === 0) {
    return { buffer: rawBuffer, stripped: [] };
  }
  return {
    buffer: Buffer.from(`${JSON.stringify(parsed, null, 2)}\n`, 'utf8'),
    stripped,
  };
}

function collectFixtureEntries(srcDir) {
  const entries = [];
  const walk = (relDir) => {
    const absDir = relDir ? path.join(srcDir, relDir) : srcDir;
    const dirents = fs.readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of dirents) {
      if (FIXTURE_SKIP_DIRS.has(dirent.name)) continue;
      if (!relDir && ALL_LOCKFILE_NAMES.has(dirent.name)) continue;
      const relPath = relDir ? path.posix.join(relDir, dirent.name) : dirent.name;
      const absPath = path.join(absDir, dirent.name);
      if (dirent.isDirectory()) {
        entries.push({ kind: 'dir', relPath, absPath });
        walk(relPath);
      } else if (dirent.isSymbolicLink()) {
        entries.push({ kind: 'symlink', relPath, absPath, target: fs.readlinkSync(absPath) });
      } else if (dirent.isFile()) {
        entries.push({ kind: 'file', relPath, absPath });
      }
    }
  };
  walk('');
  return entries;
}

function inspectFixture(srcDir, { stripProjectScripts: shouldStrip = true } = {}) {
  const hash = crypto.createHash('sha256');
  const workspacePackages = [];
  const strippedProjectScripts = [];
  for (const entry of collectFixtureEntries(srcDir)) {
    hash.update(`${entry.kind}:${entry.relPath}\0`);
    if (entry.kind === 'symlink') {
      hash.update(`${entry.target}\0`);
    } else if (entry.kind === 'file') {
      const raw = fs.readFileSync(entry.absPath);
      let staged = raw;
      if (path.posix.basename(entry.relPath) === 'package.json') {
        const parentRel = path.posix.dirname(entry.relPath);
        if (parentRel !== '.') {
          workspacePackages.push(parentRel);
        }
        if (shouldStrip) {
          const result = stripInstallLifecycleScriptsFromManifest(raw);
          staged = result.buffer;
          for (const scriptName of result.stripped) {
            strippedProjectScripts.push(`${entry.relPath}:${scriptName}`);
          }
        }
      }
      hash.update(staged);
      hash.update('\0');
    }
  }
  return {
    tree_sha256: hash.digest('hex'),
    workspace_packages: workspacePackages.sort(),
    stripped_project_scripts: strippedProjectScripts.sort(),
  };
}

function stageFixture(srcDir, dstDir, { stripProjectScripts: shouldStrip = true } = {}) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of collectFixtureEntries(srcDir)) {
    const destPath = path.join(dstDir, ...entry.relPath.split('/'));
    if (entry.kind === 'dir') {
      fs.mkdirSync(destPath, { recursive: true });
    } else if (entry.kind === 'symlink') {
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      fs.symlinkSync(entry.target, destPath);
    } else if (entry.kind === 'file') {
      fs.mkdirSync(path.dirname(destPath), { recursive: true });
      const raw = fs.readFileSync(entry.absPath);
      if (shouldStrip && path.posix.basename(entry.relPath) === 'package.json') {
        const { buffer } = stripInstallLifecycleScriptsFromManifest(raw);
        fs.writeFileSync(destPath, buffer);
      } else {
        fs.writeFileSync(destPath, raw);
      }
    }
  }
}

function findNodeModulesDirs(projectRoot) {
  const roots = [];
  const stack = [projectRoot];
  while (stack.length > 0) {
    const current = stack.pop();
    let dirents;
    try {
      dirents = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const dirent of dirents) {
      if (dirent.name === '.git' || dirent.name === '.lpm' || dirent.name === '.yarn') continue;
      if (dirent.isSymbolicLink() || !dirent.isDirectory()) continue;
      const fullPath = path.join(current, dirent.name);
      if (dirent.name === 'node_modules') {
        roots.push(fullPath);
      } else {
        stack.push(fullPath);
      }
    }
  }
  return roots.sort();
}

function countNodeModulesEntries(projectRoot) {
  const roots = findNodeModulesDirs(projectRoot);
  let totalEntries = 0;
  let files = 0;
  let directories = 0;
  let symlinks = 0;
  let other = 0;
  const stack = [...roots];
  while (stack.length > 0) {
    const current = stack.pop();
    let dirents;
    try {
      dirents = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const dirent of dirents) {
      totalEntries += 1;
      if (dirent.isSymbolicLink()) {
        symlinks += 1;
      } else if (dirent.isDirectory()) {
        directories += 1;
        stack.push(path.join(current, dirent.name));
      } else if (dirent.isFile()) {
        files += 1;
      } else {
        other += 1;
      }
    }
  }
  return {
    node_modules_roots: roots.length,
    total_entries: totalEntries,
    files,
    directories,
    symlinks,
    other,
  };
}

function removeInstallState(root) {
  const project = projectDir(root);
  for (const nmDir of findNodeModulesDirs(project)) {
    fs.rmSync(nmDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
  const stack = [project];
  while (stack.length > 0) {
    const current = stack.pop();
    let dirents;
    try {
      dirents = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const dirent of dirents) {
      if (dirent.name === '.git' || dirent.isSymbolicLink() || !dirent.isDirectory()) continue;
      const fullPath = path.join(current, dirent.name);
      if (dirent.name === '.lpm' || dirent.name === '.yarn') {
        fs.rmSync(fullPath, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      } else {
        stack.push(fullPath);
      }
    }
  }
}

// The stale row: every cache timestamp moves back by `ageSecs`, file times and
// the clocks managers keep inside their files alike, as if the cache had been
// written that long ago. Each manager then applies its own freshness rules.
function ageDependencyCache(manager, root, ageSecs) {
  const clocks = { ageSecs, expire: false };
  const metadata = moveMetadataClocks(manager, root, clocks);
  const verdicts = moveLpmVerdictClocks(manager, root, clocks);
  const moved = new Set([...metadata.retimedFiles, ...(verdicts?.retimedFiles ?? [])]);
  let otherFiles = shiftFileTimes(cacheDirsToAge(manager, root), ageSecs, moved);
  if (isLpmManager(manager)) {
    for (const sidecar of lpmStoreLinkSidecars(root)) {
      if (shiftTimes(sidecar, fs.statSync(sidecar, { throwIfNoEntry: false }), -ageSecs)) otherFiles += 1;
    }
  }
  return {
    cache_aged_files: moved.size + otherFiles,
    metadata_entries_aged: metadata.aged,
    metadata_entries_skipped: metadata.skipped,
    ...(verdicts && { verdict_entries_aged: verdicts.aged }),
  };
}

// The expired row: registry metadata goes past expiry by the clock each
// manager reads, and the package store stays warm.
function expireDependencyMetadata(manager, root, ageSecs, releaseAge = minReleaseAge) {
  const metadata = moveMetadataClocks(manager, root, { ageSecs, expire: true, releaseAge });
  const verdicts = moveLpmVerdictClocks(manager, root, { ageSecs, expire: true });
  return {
    metadata_entries_aged: metadata.aged,
    metadata_entries_skipped: metadata.skipped,
    ...(verdicts && { verdict_entries_aged: verdicts.aged }),
  };
}

// LPM re-dates a reused store link's sidecar once it is ten minutes old, so a
// store used that long ago pays that touch. Nothing else in its store is a clock.
function lpmStoreLinkSidecars(root) {
  const links = path.join(lpmHomeDir(root), 'store', 'v2', 'links');
  if (!fs.existsSync(links)) return [];
  return fs.readdirSync(links).map((name) => path.join(links, name, LPM_LINK_META_FILENAME));
}

function cacheDirsToAge(manager, root) {
  const dirs = [...dependencyCacheDirs(manager, root)];
  if (isLpmManager(manager)) dirs.push(path.join(lpmHomeDir(root), 'metadata-cache'));
  return dirs;
}

/**
 * Moves the clock `manager` reads to decide whether cached registry metadata
 * is fresh: back by `ageSecs`, or with `expire`, past expiry. Returns how many
 * readable metadata entries moved, how many were in a format the harness
 * doesn't know, and the files whose times it set. A file rewritten to move a
 * clock inside it keeps its own times, moved back by `ageSecs` in the stale row.
 */
function moveMetadataClocks(manager, root, {
  ageSecs,
  expire,
  releaseAge = minReleaseAge,
  nowSecs = Date.now() / 1000,
}) {
  const shiftBack = (secs) => secs - ageSecs;
  const pastExpiry = (secs) => Math.min(secs, nowSecs) - ageSecs;
  const fileShiftSecs = expire ? 0 : -ageSecs;
  let base;
  let result;
  switch (baseManager(manager)) {
    case 'lpm': {
      base = path.join(lpmHomeDir(root), 'cache', 'metadata');
      const margin = releaseAge ? Math.min(releaseAge.seconds, LPM_RELEASE_AGE_FRESHNESS_CAP_SECS) : 0;
      result = retimeFiles(base, classifyLpmMetadataFile, expire ? (secs) => pastExpiry(secs) - margin : shiftBack,
        moveLpmValidationTime);
      break;
    }
    case 'pnpm':
      base = path.join(homeDir(root), '.cache', 'pnpm');
      result = retimeFiles(base, (file) => classifyPnpmMirror(base, file),
        expire ? () => PNPM_EXPIRED_MIRROR_SECS : shiftBack);
      break;
    case 'bun':
      base = dependencyCacheDir(manager, root);
      result = retimeBunManifests(base, expire ? pastExpiry : shiftBack, { nowSecs, fileShiftSecs });
      break;
    case 'npm':
      base = path.join(dependencyCacheDir(manager, root), 'index-v5');
      result = retimeNpmIndex(base, { ageSecs, expire, nowSecs, fileShiftSecs });
      break;
    default:
      throw new Error(`${manager}: ${scenarioUnsupportedReason(manager, 'stale-cache-warm')}`);
  }
  if (result.aged === 0) {
    const scenario = expire ? 'expired-metadata-warm' : 'stale-cache-warm';
    const skipped = result.skipped > 0 ? ` (${result.skipped} in a format it doesn't recognize)` : '';
    throw new PreparationError(
      `${manager} ${scenario} found no registry metadata to age under ${base}${skipped}; update the harness for this ${manager} version`,
    );
  }
  return result;
}

/** Whether `relative`, a path inside pnpm's cache, is in one of its metadata mirror directories. */
function isPnpmMetadataPath(relative) {
  return relative.split(path.sep).slice(0, -1).some((segment) => PNPM_METADATA_MIRROR_DIR.test(segment));
}

/** 'clock' for a pnpm mirror it can read, 'skip' for a mirror in another format, 'other' for anything else. */
function classifyPnpmMirror(base, file) {
  if (!isPnpmMetadataPath(path.relative(base, file)) || !file.endsWith('.jsonl')) return 'other';
  return readHead(file, PNPM_MIRROR_FORMAT_ID.length).toString('latin1') === PNPM_MIRROR_FORMAT_ID ? 'clock' : 'skip';
}

/**
 * 'clock' for an LPM metadata file in a known format with a complete header
 * and a payload, 'skip' for any other file with an LPM metadata header,
 * 'other' for files that aren't metadata.
 */
function classifyLpmMetadataFile(file) {
  const head = readHead(file, 64 + LPM_METADATA_ETAG_LINE_CAP);
  if (!head.subarray(0, LPM_METADATA_HEADER_PREFIX.length).equals(Buffer.from(LPM_METADATA_HEADER_PREFIX))) {
    return 'other';
  }
  const lines = [];
  let start = 0;
  for (let index = 0; index < 4; index += 1) {
    const end = head.indexOf(0x0a, start);
    if (end === -1) return 'skip';
    lines.push(head.subarray(start, end).toString('latin1'));
    start = end + 1;
  }
  const [format, freshness, etag, contentId] = lines;
  const readable = LPM_METADATA_CACHE_HEADERS.has(format) && LPM_METADATA_FRESHNESS_LINE.test(freshness)
    && etag.length <= LPM_METADATA_ETAG_LINE_CAP && /^[0-9a-fA-F]{32}$/.test(contentId) && head.length > start;
  return readable ? 'clock' : 'skip';
}

/**
 * LPM records when the registry last validated an entry on its freshness
 * line, and its release-age window reads that time rather than the file's.
 * Moves it by `shiftSecs` with the expiry; zero (stale answers forbidden)
 * and entries without one stay as they are. Writing the file moves its
 * mtime, so the caller sets the times afterwards.
 */
function moveLpmValidationTime(file, shiftSecs) {
  const head = readHead(file, 64);
  const lineStart = head.indexOf(0x0a) + 1;
  const lineEnd = head.indexOf(0x0a, lineStart);
  if (lineStart === 0 || lineEnd === -1) return;
  const match = /^\d{1,20} (\d{10})$/.exec(head.subarray(lineStart, lineEnd).toString('latin1'));
  if (!match || Number(match[1]) === 0) return;
  const moved = String(Math.max(1, Math.floor(Number(match[1]) + shiftSecs))).padStart(10, '0');
  const fd = fs.openSync(file, 'r+');
  try {
    fs.writeSync(fd, moved, lineEnd - 10, 'latin1');
  } finally {
    fs.closeSync(fd);
  }
}

function readHead(file, length) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
  } catch (error) {
    if (error.code === 'ENOENT') return Buffer.alloc(0);
    throw error;
  }
  try {
    const head = Buffer.alloc(length);
    return head.subarray(0, fs.readSync(fd, head, 0, length, 0));
  } finally {
    fs.closeSync(fd);
  }
}

/** Regular files and directories under `base`; symlinks are not followed. */
function cacheTree(base) {
  const tree = { files: [], dirs: [] };
  if (!fs.existsSync(base)) return tree;
  const stack = [base];
  while (stack.length > 0) {
    const current = stack.pop();
    tree.dirs.push(current);
    let dirents;
    try {
      dirents = fs.readdirSync(current, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error;
    }
    for (const dirent of dirents) {
      const fullPath = path.join(current, dirent.name);
      if (dirent.isDirectory()) stack.push(fullPath);
      else if (dirent.isFile()) tree.files.push(fullPath);
    }
  }
  return tree;
}

/** Sets the mtime of each file `classify` calls 'clock' to `retime(mtime)`, in seconds, moving its atime as far. */
function retimeFiles(base, classify, retime, moveInnerClock = null) {
  const result = { aged: 0, skipped: 0, retimedFiles: new Set() };
  for (const file of cacheTree(base).files) {
    // Before `classify` reads the file, which can update its access time.
    const stat = fs.statSync(file, { throwIfNoEntry: false });
    if (!stat) continue;
    const kind = classify(file);
    if (kind === 'skip') result.skipped += 1;
    if (kind !== 'clock') continue;
    const mtime = Math.max(0, retime(stat.mtimeMs / 1000));
    moveInnerClock?.(file, mtime - stat.mtimeMs / 1000);
    fs.utimesSync(file, Math.max(0, stat.atimeMs / 1000 + mtime - stat.mtimeMs / 1000), mtime);
    result.aged += 1;
    result.retimedFiles.add(file);
  }
  return result;
}

/** Moves the times of every file and directory under `bases` back by `ageSecs`, except `skip`. */
function shiftFileTimes(bases, ageSecs, skip = new Set()) {
  let shifted = 0;
  for (const base of bases) {
    const { files, dirs } = cacheTree(base);
    for (const file of files) {
      if (!skip.has(file) && shiftTimes(file, fs.statSync(file, { throwIfNoEntry: false }), -ageSecs)) shifted += 1;
    }
    for (const dir of dirs) shiftTimes(dir, fs.statSync(dir, { throwIfNoEntry: false }), -ageSecs);
  }
  return shifted;
}

/** Sets `target`'s times to those in `stat` moved by `shiftSecs`. */
function shiftTimes(target, stat, shiftSecs) {
  if (!stat) return false;
  fs.utimesSync(target, Math.max(0, stat.atimeMs / 1000 + shiftSecs), Math.max(0, stat.mtimeMs / 1000 + shiftSecs));
  return true;
}

// Bun keeps an absolute expiry inside each manifest file; file times don't
// move it. Patch only manifests in a cache format whose layout is known.
function retimeBunManifests(cacheDir, retime, { nowSecs, fileShiftSecs }) {
  const result = { aged: 0, skipped: 0, retimedFiles: new Set() };
  if (!fs.existsSync(cacheDir)) return result;
  const prefix = Buffer.from(BUN_MANIFEST_HEADER_PREFIX);
  for (const name of fs.readdirSync(cacheDir)) {
    if (!name.endsWith('.npm')) continue;
    const file = path.join(cacheDir, name);
    const before = fs.statSync(file);
    const fd = fs.openSync(file, 'r+');
    let rewritten = false;
    try {
      const head = Buffer.alloc(128);
      const read = fs.readSync(fd, head, 0, head.length, 0);
      const versionEnd = head.subarray(0, read).indexOf(0x0a, prefix.length);
      // Another header, or a file cut off before its format line ends.
      if (read < prefix.length || !head.subarray(0, prefix.length).equals(prefix) || versionEnd === -1) {
        result.skipped += 1;
        continue;
      }
      const version = head.subarray(prefix.length, versionEnd).toString('latin1');
      const format = BUN_MANIFEST_FORMATS.get(version);
      if (format === undefined) {
        throw new PreparationError(
          `bun manifest ${name} uses cache format v${version}, whose layout the harness doesn't know; add its expiry offset`,
        );
      }
      if (before.size < format.minBytes) {
        result.skipped += 1;
        continue;
      }
      const current = head.readUInt32LE(format.expiryOffset);
      if (current < nowSecs - 365 * 86_400 || current > nowSecs + 31 * 86_400) {
        throw new PreparationError(
          `bun manifest ${name} (format v${version}) holds ${current} where its expiry should be; the layout has changed`,
        );
      }
      const expiry = Buffer.alloc(4);
      expiry.writeUInt32LE(Math.max(0, Math.floor(retime(current))));
      fs.writeSync(fd, expiry, 0, 4, format.expiryOffset);
      rewritten = true;
      result.aged += 1;
    } finally {
      fs.closeSync(fd);
    }
    if (rewritten) {
      shiftTimes(file, before, fileShiftSecs);
      result.retimedFiles.add(file);
    }
  }
  return result;
}

// npm (make-fetch-happen) dates each cached response by the `metadata.time`
// in its cacache index entry, or the entry's own `time` when an older version
// wrote none, and reuses it while that age is within the response's freshness
// lifetime. Every index line is `<sha1 of the JSON>\t<JSON>`; cacache ignores a
// line whose hash doesn't match, so a rewritten entry gets a new hash. Other
// entries, such as audit's advisory cache, have no freshness clock.
function retimeNpmIndex(indexDir, { ageSecs, expire, nowSecs, fileShiftSecs }) {
  const result = { aged: 0, skipped: 0, retimedFiles: new Set() };
  const cacheDir = path.dirname(indexDir);
  for (const file of cacheTree(indexDir).files) {
    const before = fs.statSync(file);
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    let changed = false;
    const rewritten = lines.map((line) => {
      const tab = line.indexOf('\t');
      const json = line.slice(tab + 1);
      let entry = null;
      if (tab !== -1 && sha1(json) === line.slice(0, tab)) {
        try {
          entry = JSON.parse(json);
        } catch {
          // Counted below.
        }
      }
      if (entry === null) {
        result.skipped += 1;
        return line;
      }
      const meta = entry.metadata;
      const clock = Number.isFinite(meta?.time) ? meta.time : entry.time;
      if (!entry.key?.startsWith(NPM_HTTP_CACHE_KEY_PREFIX) || !meta || !Number.isFinite(clock)) return line;
      const resHeaders = meta.resHeaders ?? {};
      const metadataResponse = isNpmMetadataResponse(resHeaders);
      let shiftMs = ageSecs * 1000;
      if (expire) {
        if (!metadataResponse) return line;
        const pastLifetimeMs = (npmFreshnessLifetimeSecs(resHeaders, clock) + ageSecs) * 1000;
        shiftMs = clock - (Math.min(clock, nowSecs * 1000) - pastLifetimeMs);
      }
      if (Number.isFinite(meta.time)) meta.time -= shiftMs;
      if (Number.isFinite(entry.time)) entry.time -= shiftMs;
      // The server's clock moves with the response; Last-Modified describes the
      // document, and npm sends it back when it revalidates.
      for (const header of ['date', 'expires']) {
        const value = Date.parse(resHeaders[header] ?? '');
        if (Number.isFinite(value)) resHeaders[header] = new Date(value - shiftMs).toUTCString();
      }
      if (metadataResponse && cacacheContentExists(cacheDir, entry.integrity)) result.aged += 1;
      changed = true;
      const updated = JSON.stringify(entry);
      return `${sha1(updated)}\t${updated}`;
    });
    if (!changed) continue;
    fs.writeFileSync(file, rewritten.map((line) => `\n${line}`).join(''));
    shiftTimes(file, before, fileShiftSecs);
    result.retimedFiles.add(file);
  }
  return result;
}

/** Whether a cached npm response is registry metadata (a JSON document) rather than a tarball. */
function isNpmMetadataResponse(resHeaders) {
  return /\bjson\b/i.test(String(resHeaders['content-type'] ?? ''));
}

/**
 * How long npm treats a cached response as fresh, in seconds, plus the
 * stale-while-revalidate window in which it still serves it, matching
 * http-cache-semantics as make-fetch-happen configures it (a private cache).
 */
function npmFreshnessLifetimeSecs(resHeaders, responseTimeMs) {
  const cacheControl = {};
  for (const part of String(resHeaders['cache-control'] ?? '').trim().split(',')) {
    const [key, value] = part.split('=', 2);
    if (key.trim()) cacheControl[key.trim()] = value === undefined ? true : value.trim().replace(/^"|"$/g, '');
  }
  const seconds = (value) => {
    const parsed = parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : 0;
  };
  const staleWhileRevalidate = seconds(cacheControl['stale-while-revalidate'] ?? 0);
  if (cacheControl['no-cache'] || cacheControl['no-store'] || resHeaders.vary === '*') return staleWhileRevalidate;
  if (cacheControl['max-age']) return seconds(cacheControl['max-age']) + staleWhileRevalidate;
  const minimum = cacheControl.immutable ? 86_400 : 0;
  const parsedDate = Date.parse(resHeaders.date ?? '');
  const serverDate = Number.isFinite(parsedDate) ? parsedDate : responseTimeMs;
  let lifetime = minimum;
  if (resHeaders.expires) {
    const expires = Date.parse(resHeaders.expires);
    lifetime = Number.isNaN(expires) || expires < serverDate ? 0 : Math.max(minimum, (expires - serverDate) / 1000);
  } else if (resHeaders['last-modified']) {
    const lastModified = Date.parse(resHeaders['last-modified']);
    if (Number.isFinite(lastModified) && serverDate > lastModified) {
      lifetime = Math.max(minimum, ((serverDate - lastModified) / 1000) * 0.1);
    }
  }
  return lifetime + staleWhileRevalidate;
}

/** Whether cacache holds the content an index entry points at. */
function cacacheContentExists(cacheDir, integrity) {
  const match = /^([a-z0-9]+)-([A-Za-z0-9+/]+=*)/.exec(String(integrity ?? '').trim());
  if (!match) return false;
  const hex = Buffer.from(match[2], 'base64').toString('hex');
  return fs.existsSync(path.join(cacheDir, 'content-v2', match[1], hex.slice(0, 2), hex.slice(2, 4), hex.slice(4)));
}

// LPM's monitor verdicts carry their own expiry, a few minutes after they were
// fetched, and file times don't move it. The stale row shifts each one back by
// `ageSecs`; the expired row puts each one at least `ageSecs` in the past.
// Returns null for managers other than LPM.
function moveLpmVerdictClocks(manager, root, { ageSecs, expire, nowSecs = Math.floor(Date.now() / 1000) }) {
  if (!isLpmManager(manager)) return null;
  const dir = path.join(lpmHomeDir(root), 'cache', 'metadata', 'firewall-verdicts');
  const result = { aged: 0, retimedFiles: new Set() };
  for (const name of fs.existsSync(dir) ? fs.readdirSync(dir) : []) {
    if (!name.endsWith('.json')) continue;
    const file = path.join(dir, name);
    const before = fs.statSync(file);
    let cache = null;
    try {
      cache = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      // Reported below as an unrecognized layout.
    }
    if (cache?.version !== LPM_VERDICT_CACHE_VERSION || typeof cache.entries !== 'object' || cache.entries === null) {
      throw new PreparationError(
        `LPM verdict cache ${name} is not version ${LPM_VERDICT_CACHE_VERSION}; update the harness for this LPM version`,
      );
    }
    for (const entry of Object.values(cache.entries)) {
      if (!Number.isSafeInteger(entry?.expires_at)) {
        throw new PreparationError(`LPM verdict cache ${name} has an entry without an expiry`);
      }
      const from = expire ? Math.min(entry.expires_at, nowSecs) : entry.expires_at;
      entry.expires_at = Math.max(0, from - ageSecs);
      result.aged += 1;
    }
    // Rewriting in place keeps the owner-only mode LPM requires of the file.
    fs.writeFileSync(file, JSON.stringify(cache));
    shiftTimes(file, before, expire ? 0 : -ageSecs);
    result.retimedFiles.add(file);
  }
  return result;
}

function removeLockfiles(manager, project) {
  for (const name of managerLockfileNames(manager)) {
    fs.rmSync(path.join(project, name), { force: true });
  }
}

function clearDependencyCache(manager, root) {
  for (const target of dependencyCacheDirs(manager, root)) {
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
  if (isLpmManager(manager)) {
    fs.rmSync(path.join(lpmHomeDir(root), 'metadata-cache'), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

function clearAllDependencyState(manager, root) {
  clearDependencyCache(manager, root);
  if (isLpmManager(manager)) {
    fs.rmSync(path.join(lpmHomeDir(root), 'store'), { recursive: true, force: true });
  }
}

function captureState(manager, root, prepInfo = {}) {
  const nodeModulesDirs = findNodeModulesDirs(projectDir(root));
  const nodeModules = nodeModulesDirs.length > 0;
  return {
    lockfile: lockfilePresent(manager, projectDir(root)),
    node_modules: nodeModules,
    node_modules_roots: nodeModulesDirs.length,
    project_lpm: fs.existsSync(path.join(projectDir(root), '.lpm')),
    cache: dependencyCachePresent(manager, root),
    cache_aged_files: prepInfo?.cache_aged_files,
    metadata_entries_aged: prepInfo?.metadata_entries_aged,
    metadata_entries_skipped: prepInfo?.metadata_entries_skipped,
    verdict_entries_aged: prepInfo?.verdict_entries_aged,
    package_store: isLpmManager(manager) ? hasEntries(path.join(lpmHomeDir(root), 'store')) : undefined,
    installed_resolves: nodeModules ? verifyInstalledProject(root).ok : false,
  };
}

function assertScenarioState(manager, scenario, state) {
  const expected = {
    'first-install': { lockfile: false, node_modules: false, cache: false },
    'fresh-checkout-warm-cache': { lockfile: false, node_modules: false, cache: true },
    'stale-cache-warm': { lockfile: false, node_modules: false, cache: true },
    'expired-metadata-warm': { lockfile: false, node_modules: false, cache: true },
    'ci-cold-cache': { lockfile: true, node_modules: false, cache: false },
    'ci-warm-cache': { lockfile: true, node_modules: false, cache: true },
    'installed-cache-gone': { lockfile: true, node_modules: true, cache: false },
    'up-to-date': { lockfile: true, node_modules: true, cache: true },
  }[scenario];
  assert.deepEqual(
    { lockfile: state.lockfile, node_modules: state.node_modules, cache: state.cache },
    expected,
    `${manager} ${scenario} setup`,
  );
  assert.equal(
    state.installed_resolves,
    expected.node_modules,
    `${manager} ${scenario} installed graph validity`,
  );
  if (CACHE_AGE_SCENARIOS.has(scenario)) {
    assert.ok(
      Number.isSafeInteger(state.metadata_entries_aged) && state.metadata_entries_aged > 0,
      `${manager} ${scenario} must age at least one registry metadata entry`,
    );
  }
  if (isLpmManager(manager)) {
    const storeExpected = !['first-install', 'ci-cold-cache'].includes(scenario);
    assert.equal(state.package_store, storeExpected, `lpm ${scenario} package store setup`);
  }
}

function dependencyCachePresent(manager, root) {
  return dependencyCacheDirs(manager, root).some(hasEntries);
}

function dependencyCacheDirs(manager, root) {
  const dirs = [dependencyCacheDir(manager, root)];
  if (manager === 'pnpm') dirs.push(path.join(homeDir(root), '.cache', 'pnpm'));
  if (manager === 'aube' || manager === 'nub') {
    dirs.push(path.join(homeDir(root), '.local', 'share', manager, 'store'));
  }
  return dirs;
}

function dependencyCacheDir(manager, root) {
  switch (baseManager(manager)) {
    case 'lpm':
      return path.join(lpmHomeDir(root), 'cache');
    case 'bun':
      return path.join(homeDir(root), '.bun', 'install', 'cache');
    case 'pnpm':
      return path.join(homeDir(root), '.pnpm-store');
    case 'npm':
      return path.join(homeDir(root), '.npm', '_cacache');
    case 'aube':
      return path.join(homeDir(root), '.cache', 'aube');
    case 'nub':
      return path.join(homeDir(root), '.cache', 'nub', 'pm');
    case 'deno':
      return path.join(homeDir(root), '.cache', 'deno', 'npm');
    case 'vlt':
      return path.join(homeDir(root), 'vlt-cache');
    case 'upm':
      return path.join(homeDir(root), 'upm-store');
    case 'yarn':
      return path.join(homeDir(root), '.yarn-global');
    default:
      throw new Error(`unsupported manager: ${manager}`);
  }
}

function hasEntries(target) {
  try {
    return fs.readdirSync(target).length > 0;
  } catch {
    return false;
  }
}

function lockfilePresent(manager, project) {
  return managerLockfileNames(manager).some((name) => fs.existsSync(path.join(project, name)));
}

function managerLockfileNames(manager) {
  switch (baseManager(manager)) {
    case 'lpm':
      return ['lpm.lock', 'lpm.lockb'];
    case 'bun':
      return ['bun.lock', 'bun.lockb'];
    case 'pnpm':
      return ['pnpm-lock.yaml'];
    case 'npm':
      return ['package-lock.json', 'npm-shrinkwrap.json'];
    case 'aube':
      return ['aube-lock.yaml'];
    case 'nub':
      return ['nub.lock'];
    case 'deno':
      return ['deno.lock'];
    case 'vlt':
      return ['vlt-lock.json'];
    case 'upm':
      return ['upm.lock'];
    case 'yarn':
      return ['yarn.lock'];
    default:
      throw new Error(`unsupported manager: ${manager}`);
  }
}

function runInstall({ manager, root, output, measured, timing = false, allowUpToDate = false }) {
  fs.mkdirSync(output, { recursive: true });
  const command = installCommand(manager, root, timing);
  const env = managerEnv(manager, root, timing);
  writeJson(path.join(output, 'command.json'), { command, cwd: projectDir(root), manager,
    lpm_firewall_override: isLpmManager(manager) ? env.LPM_NPM_FIREWALL : undefined,
    min_release_age: minReleaseAge ?? undefined,
    lpm_release_age_policy: isLpmManager(manager) ? lpmReleaseAgePolicy : undefined });
  const timePath = path.join(output, 'time.txt');
  const timed = measured ? timedCommand(command, timePath) : { command, enabled: false };
  const actual = timed.command;
  const { result, wallMs, cleanupMs } = runOwnedCommand(actual, {
    cwd: projectDir(root),
    env,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
    timeout: timeoutMs,
  });
  const backgroundDrainMs = drainManagerWorkers(manager);
  fs.writeFileSync(path.join(output, 'stdout.log'), result.stdout ?? '');
  fs.writeFileSync(path.join(output, 'stderr.log'), result.stderr ?? '');
  if (result.error) {
    fs.writeFileSync(path.join(output, 'spawn-error.txt'), `${result.error.stack ?? result.error}\n`);
  }
  const timeOutput = timed.enabled && fs.existsSync(timePath) ? fs.readFileSync(timePath, 'utf8') : '';
  const parsed = isLpmManager(manager) ? parseJson(result.stdout) : null;
  if (parsed) {
    writeJson(path.join(output, 'stdout.json'), parsed);
  }
  const firewallReport = extractFirewallReport(parsed);
  const firewallValidation = verifyFirewall(parsed, manager, firewallModeFor(manager), allowUpToDate);
  return {
    ok: result.status === 0 && !result.error && (!isLpmManager(manager) || parsed !== null) && firewallValidation.ok,
    exit_code: result.status ?? 1,
    signal: result.signal,
    spawn_error: result.error ? String(result.error) : undefined,
    wall_ms: wallMs,
    timeout_cleanup_ms: cleanupMs,
    background_drain_ms: backgroundDrainMs,
    max_rss_bytes: timed.enabled ? parseMaxRssBytes(timeOutput, process.platform) : undefined,
    peak_memory_footprint_bytes: timed.enabled
      ? parsePeakMemoryFootprintBytes(timeOutput, process.platform)
      : undefined,
    stdout_tail: tail(result.stdout ?? ''),
    stderr_tail: tail(result.stderr ?? ''),
    duration_ms: numberAt(parsed, ['duration_ms']),
    package_count: numberAt(parsed, ['count']),
    downloaded: numberAt(parsed, ['downloaded']),
    cached: numberAt(parsed, ['cached']),
    firewall: firewallReport,
    firewall_validation: firewallValidation,
    linked: numberAt(parsed, ['linked']),
    resolve_ms: numberAt(parsed, ['timing', 'resolve_ms']),
    fetch_ms: numberAt(parsed, ['timing', 'fetch_ms']),
    link_ms: numberAt(parsed, ['timing', 'link_ms']),
    link_reuse_check_sum_ms: numberAt(parsed, [
      'timing',
      'detail',
      'link',
      'v2_one',
      'reuse_check_sum_ms',
    ]),
    link_touch_sum_ns: numberAt(parsed, [
      'timing',
      'detail',
      'link',
      'v2_one',
      'touch_sum_ns',
    ]),
    ...streamingPipelineMetrics(parsed),
  };
}

function extractFirewallReport(parsed) {
  const direct = parsed?.security?.firewall ?? parsed?.firewall;
  if (direct) return direct;
  if (parsed?.recursive !== true || !Array.isArray(parsed.targets)) return undefined;
  const reports = [];
  let missingTargetReports = 0;
  for (const target of parsed.targets) {
    const report = target?.security?.firewall ?? target?.firewall;
    if (report) {
      reports.push(report);
    } else if (target?.up_to_date !== true && target?.no_dependencies !== true) {
      missingTargetReports += 1;
    }
  }
  if (reports.length === 0) return missingTargetReports > 0 ? { missing_target_reports: missingTargetReports } : undefined;
  const sumInt = (key) => {
    const vals = reports.map((report) => report[key]);
    return vals.every((val) => Number.isSafeInteger(val))
      ? vals.reduce((acc, val) => acc + val, 0)
      : undefined;
  };
  const sumNum = (selector) => {
    const vals = reports.map(selector).filter(Number.isFinite);
    return vals.length > 0 ? vals.reduce((acc, val) => acc + val, 0) : undefined;
  };
  const maxNum = (selector) => {
    const vals = reports.map(selector).filter(Number.isFinite);
    return vals.length > 0 ? Math.max(...vals) : undefined;
  };
  const single = (key) => {
    const values = new Set(reports.map((report) => report[key]));
    return values.size === 1 ? [...values][0] : 'mixed';
  };
  return {
    enabled: reports.every((report) => report.enabled === true),
    mode: single('mode'),
    lookup_mode: single('lookup_mode'),
    rpc_failed: reports.some((report) => report.rpc_failed !== false),
    offline_skipped: reports.some((report) => report.offline_skipped !== false),
    checked_count: sumInt('checked_count'),
    allow_count: sumInt('allow_count'),
    warn_count: sumInt('warn_count'),
    block_count: sumInt('block_count'),
    unknown_count: sumInt('unknown_count'),
    matched_count: sumInt('matched_count'),
    unattributed_block_count: sumInt('unattributed_block_count'),
    bypassed_count: sumInt('bypassed_count'),
    batch_ms: maxNum((report) => report.batch_ms),
    chunk_count: sumInt('chunk_count'),
    cache_hit_count: sumInt('cache_hit_count'),
    join_wait_ms: maxNum((report) => report.join_wait_ms),
    chunk_sum_ms: sumNum((report) => report.chunk_sum_ms),
    chunk_max_ms: maxNum((report) => report.chunk_max_ms),
    client: { requestMs: sumNum((report) => report.client?.requestMs) },
    worker: { entitlementMs: sumNum((report) => report.worker?.entitlementMs) },
    target_reports: reports.length,
    missing_target_reports: missingTargetReports,
    // Targets install concurrently, so wall-clock fields take the slowest one.
    maximum_over_targets: ['batch_ms', 'join_wait_ms', 'chunk_max_ms'],
  };
}

function isUpToDateReport(parsed) {
  if (parsed?.up_to_date === true) return true;
  if (parsed?.recursive === true && Array.isArray(parsed.targets) && parsed.targets.length > 0) {
    return parsed.targets.every((target) => target?.up_to_date === true || target?.no_dependencies === true);
  }
  return false;
}

function verifyFirewall(parsed, manager, mode, allowUpToDate = false) {
  if (!isLpmManager(manager) || !['monitor', 'enforce'].includes(mode)) {
    return { ok: true, status: 'not-requested' };
  }
  const firewall = extractFirewallReport(parsed);
  if (!firewall && allowUpToDate && isUpToDateReport(parsed)) {
    return { ok: true, status: 'up-to-date-after-validated-preparation' };
  }
  if (firewall?.missing_target_reports > 0) {
    return { ok: false, error: `${firewall.missing_target_reports} workspace target(s) installed dependencies without a firewall report` };
  }
  if (!firewall || firewall.enabled !== true || firewall.mode !== mode) {
    return { ok: false, error: `missing enabled ${mode} firewall report` };
  }
  if (firewall.rpc_failed !== false || firewall.offline_skipped !== false) {
    return { ok: false, error: 'firewall request failed, was skipped, or has no completion status' };
  }
  // Unknown is a verdict classification that overlaps the action counts.
  const counts = ['allow_count', 'warn_count', 'block_count'].map((key) => firewall[key]);
  if (!Number.isSafeInteger(firewall.checked_count) || firewall.checked_count <= 0 ||
      counts.some((count) => !Number.isSafeInteger(count) || count < 0) ||
      !Number.isSafeInteger(firewall.unknown_count) || firewall.unknown_count < 0 ||
      firewall.unknown_count > firewall.checked_count ||
      counts.reduce((sum, count) => sum + count, 0) !== firewall.checked_count) {
    return { ok: false, error: 'firewall report has no complete verdict counts' };
  }
  return { ok: true, status: 'validated-verdicts' };
}

function runOwnedCommand(command, options) {
  const ownsGroup = process.platform !== 'win32';
  const started = process.hrtime.bigint();
  const result = spawnSync(command[0], command.slice(1), {
    ...options,
    detached: ownsGroup,
    killSignal: 'SIGKILL',
  });
  const wallMs = Number((process.hrtime.bigint() - started) / 1_000_000n);
  const cleanupStarted = Date.now();
  if (result.error && ownsGroup && Number.isInteger(result.pid) && result.pid > 0) {
    // The detached spawn owns this group, including children of the timing wrapper.
    const group = -result.pid;
    for (const signal of ['SIGTERM', 'SIGKILL']) {
      try { process.kill(group, signal); } catch (error) {
        if (error.code !== 'ESRCH' && !(error.code === 'EPERM' && !processGroupExists(group))) throw error;
        break;
      }
      const deadline = Date.now() + 1000;
      while (processGroupExists(group) && Date.now() < deadline) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
      if (!processGroupExists(group)) break;
    }
    if (processGroupExists(group)) throw new Error(`Timed-out process group ${result.pid} did not exit`);
  }
  return { result, wallMs, cleanupMs: Date.now() - cleanupStarted };
}

function processGroupExists(group) {
  try {
    process.kill(group, 0);
    return true;
  } catch (error) {
    if (error.code === 'EPERM') {
      const snapshot = spawnSync('ps', ['-axo', 'pgid=,stat='], { encoding: 'utf8', timeout: 5000 });
      if (snapshot.status !== 0) throw new Error('Could not inspect timed-out process group', { cause: error });
      return snapshot.stdout.split('\n').some(line => {
        const match = line.trim().match(/^(\d+)\s+(\S+)$/);
        return match && Number(match[1]) === -group && !match[2].startsWith('Z');
      });
    }
    if (error.code !== 'ESRCH') throw error;
    return false;
  }
}

function backgroundWorkerPids(snapshot, directory) {
  const scripts = [
    'registry-client-src-revalidate.js', 'cache-unzip-src-unzip.js',
    'security-archive-src-update-expired.js', 'rollback-remove-src-remove.js',
  ].map((name) => path.join(directory, name));
  const titles = new Set(['vlt-cache-revalidate', 'vlt-cache-unzip', 'vlt-security-archive-update']);
  return snapshot.split('\n').flatMap((line) => {
    const match = line.match(/^\s*(\d+)\s+(.+)$/);
    if (!match) return [];
    const args = match[2].trim().split(/\s+/);
    return titles.has(args[0]) || scripts.some((script) => args.includes(script)) ? [Number(match[1])] : [];
  });
}

function drainManagerWorkers(manager) {
  if (manager !== 'vlt') return 0;
  const directory = path.dirname(fs.realpathSync(managerBinary(manager) === 'vlt' ? commandPath('vlt') : managerBinary(manager)));
  const started = Date.now();
  let quietChecks = 0;
  while (Date.now() - started < 30_000) {
    const snapshot = spawnSync('ps', ['-axo', 'pid=,args='], { encoding: 'utf8', timeout: 5000 });
    if (snapshot.status !== 0) throw new Error('Could not check vlt background workers');
    quietChecks = backgroundWorkerPids(snapshot.stdout, directory).length === 0 ? quietChecks + 1 : 0;
    if (quietChecks === 2) return Date.now() - started;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);
  }
  throw new Error('vlt background workers did not finish within 30 seconds');
}

function installCommand(
  manager,
  root,
  timing,
  {
    releaseAge = minReleaseAge,
    noEngineStrict = lpmNoEngineStrict,
  } = {},
) {
  switch (baseManager(manager)) {
    case 'lpm': {
      const command = [
        lpmBin,
        '--json',
        'install',
        '--policy=deny',
        '--no-security-summary',
        '--no-skills',
      ];
      if (noEngineStrict) {
        command.push('--no-engine-strict');
      }
      if (releaseAge) {
        command.push(`--min-release-age=${releaseAge.lpm_arg}`);
      }
      if (timing) {
        command.push('--timing');
      }
      return command;
    }
    case 'bun': {
      const command = [managerBinary(manager), 'install', '--ignore-scripts'];
      if (releaseAge) {
        command.push(`--minimum-release-age=${releaseAge.seconds}`);
      }
      return command;
    }
    case 'pnpm': {
      const command = [
        managerBinary(manager),
        'install',
        '--ignore-scripts',
        '--reporter',
        'silent',
        '--store-dir',
        dependencyCacheDir(manager, root),
      ];
      if (noEngineStrict) {
        command.push('--config.engine-strict=false');
      }
      if (releaseAge) {
        command.push(`--config.minimum-release-age=${releaseAge.minutes}`);
      }
      return command;
    }
    case 'npm': {
      const command = [managerBinary(manager), 'install', '--ignore-scripts', '--no-fund', '--loglevel', 'silent'];
      if (releaseAge) {
        command.push('--min-release-age', String(releaseAge.fractional_days));
      }
      return command;
    }
    case 'aube':
      return [managerBinary(manager), 'install', '--ignore-scripts', '--prefer-frozen-lockfile'];
    case 'nub': {
      const command = [managerBinary(manager), 'install', '--ignore-scripts', '--prefer-frozen-lockfile'];
      if (releaseAge) {
        command.push('--minimum-release-age', releaseAge.minutes === null ? `${releaseAge.seconds}s` : String(releaseAge.minutes));
      }
      return command;
    }
    case 'deno': {
      const command = [managerBinary(manager), 'install', '--node-modules-dir=auto'];
      if (releaseAge) {
        command.push(`--minimum-dependency-age=${releaseAge.minutes}`);
      }
      return command;
    }
    case 'vlt':
      return [managerBinary(manager), 'install', '--cache', dependencyCacheDir(manager, root),
        '--registry', 'https://registry.npmjs.org/', '--registries', 'npm=https://registry.npmjs.org/'];
    case 'upm': {
      const command = [managerBinary(manager), 'install', '--store', dependencyCacheDir(manager, root)];
      if (releaseAge) {
        command.push('--min-release-age', String(releaseAge.days));
      }
      return command;
    }
    case 'yarn':
      return [managerBinary(manager), 'install'];
    default:
      throw new Error(`unsupported manager: ${manager}`);
  }
}

function managerEnv(
  manager,
  root,
  timing = false,
  firewallMode = firewallModeFor(manager),
  releaseAge = minReleaseAge,
  noEngineStrict = lpmNoEngineStrict,
) {
  const keep = [
    'PATH',
    'SHELL',
    'LANG',
    'LC_ALL',
    'TMPDIR',
    'SSL_CERT_FILE',
    'SSL_CERT_DIR',
    'NODE_EXTRA_CA_CERTS',
    'HTTP_PROXY',
    'HTTPS_PROXY',
    'ALL_PROXY',
    'NO_PROXY',
    'http_proxy',
    'https_proxy',
    'all_proxy',
    'no_proxy',
  ];
  const env = {};
  for (const key of keep) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  env.HOME = homeDir(root);
  env.USERPROFILE = homeDir(root);
  env.XDG_CACHE_HOME = path.join(homeDir(root), '.cache');
  env.XDG_CONFIG_HOME = path.join(homeDir(root), '.config');
  env.XDG_DATA_HOME = path.join(homeDir(root), '.local', 'share');
  env.CI = '1';
  env.NO_COLOR = '1';
  env.BUN_INSTALL = path.join(homeDir(root), '.bun');
  env.BUN_INSTALL_CACHE_DIR = path.join(homeDir(root), '.bun', 'install', 'cache');
  env.PNPM_HOME = path.join(homeDir(root), '.pnpm-home');
  if (baseManager(manager) === 'pnpm') {
    // Otherwise pnpm may switch to the version a fixture's packageManager names.
    env.PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS = 'false';
    env.pnpm_config_manage_package_manager_versions = 'false';
  }
  if (noEngineStrict && baseManager(manager) === 'npm') {
    env.npm_config_engine_strict = 'false';
  }
  env.NPM_CONFIG_USERCONFIG = path.join(homeDir(root), '.npmrc');
  env.npm_config_userconfig = env.NPM_CONFIG_USERCONFIG;
  // Keeps the host's global npmrc away from every manager that reads one.
  env.NPM_CONFIG_GLOBALCONFIG = path.join(homeDir(root), '.npm-globalrc');
  env.npm_config_globalconfig = env.NPM_CONFIG_GLOBALCONFIG;
  env.NPM_CONFIG_CACHE = path.join(homeDir(root), '.npm');
  env.npm_config_cache = env.NPM_CONFIG_CACHE;
  env.AUBE_CACHE_DIR = path.join(homeDir(root), '.cache', 'aube');
  env.AUBE_STORE_DIR = path.join(homeDir(root), '.local', 'share', 'aube', 'store');
  env.AUBE_NO_UPDATE_CHECK = '1';
  env.DENO_DIR = path.join(homeDir(root), '.cache', 'deno');
  env.DENO_NO_UPDATE_CHECK = '1';
  env.DENO_NO_PROMPT = '1';
  env.YARN_GLOBAL_FOLDER = path.join(homeDir(root), '.yarn-global');
  env.YARN_NODE_LINKER = 'node-modules';
  env.YARN_ENABLE_SCRIPTS = 'false';
  env.YARN_ENABLE_IMMUTABLE_INSTALLS = 'false';
  if (releaseAge && baseManager(manager) === 'yarn') {
    env.YARN_NPM_MINIMAL_AGE_GATE = String(releaseAge.minutes);
  }
  if (isLpmManager(manager)) {
    for (const key of ['LPM_REGISTRY_URL', 'LPM_NPM_FANOUT']) {
      if (process.env[key] !== undefined) env[key] = process.env[key];
    }
    if (firewallToken !== undefined && ['monitor', 'enforce'].includes(firewallMode)) env.LPM_TOKEN = firewallToken;
    env.LPM_HOME = lpmHomeDir(root);
    env.LPM_STORE_VERSION = 'v2';
    if (firewallMode !== undefined) env.LPM_NPM_FIREWALL = firewallMode;
    if (timing) {
      env.LPM_TIMING_DETAIL = 'trace';
    }
  }
  return env;
}

function verifyInstalledProject(root, { explicitVerifyModules = verifyModules } = {}) {
  const project = projectDir(root);
  const result = spawnSync(
    process.execPath,
    [
      '-e',
      `
        const fs = require('node:fs');
        const path = require('node:path');
        const { createRequire } = require('node:module');

        const projectRoot = process.cwd();
        const explicitModules = JSON.parse(process.argv[1]);
        const SKIP_DIRS = new Set(['node_modules', '.git', '.lpm', '.yarn', '.pnpm-store']);

        function findManifestRelDirs(rootDir) {
          const found = [];
          const walk = (relDir) => {
            const absDir = relDir ? path.join(rootDir, relDir) : rootDir;
            if (fs.existsSync(path.join(absDir, 'package.json'))) {
              found.push(relDir);
            }
            let dirents;
            try {
              dirents = fs.readdirSync(absDir, { withFileTypes: true });
            } catch {
              return;
            }
            for (const dirent of dirents.sort((a, b) => a.name.localeCompare(b.name))) {
              if (SKIP_DIRS.has(dirent.name) || dirent.isSymbolicLink() || !dirent.isDirectory()) continue;
              walk(relDir ? path.posix.join(relDir, dirent.name) : dirent.name);
            }
          };
          walk('');
          return found;
        }

        function findInstalledManifest(startDir, stopDir, depName) {
          let current = path.resolve(startDir);
          const rootResolved = path.resolve(stopDir);
          while (true) {
            const candidate = path.join(current, 'node_modules', depName, 'package.json');
            if (fs.existsSync(candidate)) {
              return candidate;
            }
            if (current === rootResolved) break;
            const parent = path.dirname(current);
            if (parent === current) break;
            current = parent;
          }
          return null;
        }

        const manifestRelDirs = findManifestRelDirs(projectRoot);
        const directVersions = {};
        const workspaceDirectVersions = {};
        let directDependencyCount = 0;
        const autoResolveCandidates = [];

        for (const relDir of manifestRelDirs) {
          const absDir = relDir ? path.join(projectRoot, ...relDir.split('/')) : projectRoot;
          const manifestPath = path.join(absDir, 'package.json');
          const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
          const deps = { ...manifest.dependencies, ...manifest.devDependencies };
          const versionsForManifest = {};
          for (const depName of Object.keys(deps)) {
            const installedPkgJson = findInstalledManifest(absDir, projectRoot, depName);
            if (!installedPkgJson) {
              throw new Error(\`missing installed dependency \${depName} for \${relDir || '.'}\`);
            }
            const installed = JSON.parse(fs.readFileSync(installedPkgJson, 'utf8'));
            versionsForManifest[depName] = installed.version;
            directDependencyCount += 1;
            if (!depName.startsWith('@types/')) {
              autoResolveCandidates.push({ relDir, manifestPath, depName });
            }
          }
          if (!relDir) {
            Object.assign(directVersions, versionsForManifest);
          } else {
            workspaceDirectVersions[relDir] = versionsForManifest;
          }
        }

        const verifiedModules = [];
        if (explicitModules.length > 0) {
          for (const entry of explicitModules) {
            const colonIndex = entry.indexOf(':');
            let baseRel = '';
            let specifier = entry;
            if (colonIndex > 0 && !entry.startsWith('node:')) {
              const maybeRel = entry.slice(0, colonIndex);
              if (fs.existsSync(path.join(projectRoot, ...maybeRel.split('/'), 'package.json'))) {
                baseRel = maybeRel;
                specifier = entry.slice(colonIndex + 1);
              }
            }
            const baseManifest = path.join(
              baseRel ? path.join(projectRoot, ...baseRel.split('/')) : projectRoot,
              'package.json',
            );
            const req = createRequire(baseManifest);
            req.resolve(specifier);
            verifiedModules.push(baseRel ? \`\${baseRel}:\${specifier}\` : specifier);
          }
        } else if (Object.prototype.hasOwnProperty.call(directVersions, 'next')) {
          const req = createRequire(path.join(projectRoot, 'package.json'));
          req.resolve('next/package.json');
          verifiedModules.push('next/package.json');
        } else if (autoResolveCandidates.length > 0) {
          let resolvedAny = false;
          let lastError = null;
          for (const candidate of autoResolveCandidates.slice(0, 10)) {
            const req = createRequire(candidate.manifestPath);
            for (const spec of [\`\${candidate.depName}/package.json\`, candidate.depName]) {
              try {
                req.resolve(spec);
                verifiedModules.push(candidate.relDir ? \`\${candidate.relDir}:\${spec}\` : spec);
                resolvedAny = true;
                break;
              } catch (error) {
                lastError = error;
              }
            }
            if (resolvedAny) break;
          }
          if (!resolvedAny && lastError) {
            throw lastError;
          }
        }

        process.stdout.write(JSON.stringify({
          direct_versions: directVersions,
          workspace_direct_versions: Object.keys(workspaceDirectVersions).length > 0 ? workspaceDirectVersions : undefined,
          direct_dependency_count: directDependencyCount,
          workspace_member_count: Math.max(0, manifestRelDirs.length - 1),
          verified_modules: verifiedModules,
        }));
      `,
      JSON.stringify(explicitVerifyModules),
    ],
    {
      cwd: project,
      env: { PATH: process.env.PATH, NODE_PATH: path.join(project, 'node_modules') },
      encoding: 'utf8',
      timeout: 30_000,
    },
  );
  const parsed = parseJson(result.stdout);
  return {
    ok: result.status === 0 && parsed !== null,
    exit_code: result.status ?? 1,
    stderr_tail: tail(result.stderr ?? ''),
    direct_versions: parsed?.direct_versions ?? null,
    workspace_direct_versions: parsed?.workspace_direct_versions,
    direct_dependency_count: parsed?.direct_dependency_count ?? 0,
    workspace_member_count: parsed?.workspace_member_count ?? 0,
    verified_modules: parsed?.verified_modules ?? [],
  };
}

function summarize(rows, managerList = metadata.managers, scenarios = SCENARIOS) {
  return scenarios.map((scenario) => {
    const managers = Object.fromEntries(
      managerList.map((manager) => {
        const group = rows.filter(
          (row) => row.scenario === scenario.id && row.manager === manager && row.ok && row.verification.ok,
        );
        return [
          manager,
          {
            successful_samples: group.length,
            unsupported_samples: rows.filter(
              (row) => row.scenario === scenario.id && row.manager === manager && row.phase === 'unsupported',
            ).length,
            firewall: isLpmManager(manager) && ['monitor', 'enforce'].includes(firewallModeFor(manager))
              ? summarizeFirewall(group) : undefined,
            wall_ms: stats(group.map((row) => row.wall_ms)),
            max_rss_bytes: stats(group.map((row) => row.max_rss_bytes)),
            peak_memory_footprint_bytes: stats(
              group.map((row) => row.peak_memory_footprint_bytes),
            ),
            node_modules_entries: stats(group.map((row) => row.node_modules_stats?.total_entries)),
            node_modules_symlinks: stats(group.map((row) => row.node_modules_stats?.symlinks)),
            resolve_ms: stats(group.map((row) => row.resolve_ms)),
            fetch_ms: stats(group.map((row) => row.fetch_ms)),
            link_ms: stats(group.map((row) => row.link_ms)),
            link_reuse_check_sum_ms: stats(
              group.map((row) => row.link_reuse_check_sum_ms),
            ),
            link_touch_sum_ns: stats(group.map((row) => row.link_touch_sum_ns)),
          },
        ];
      }),
    );
    return {
      scenario: scenario.id,
      title: scenario.title,
      state: scenario.state,
      managers,
      lpm_ratios: Object.fromEntries(
        managerList.map((manager) => [
          manager,
          {
            wall: ratio(managers.lpm.wall_ms?.median, managers[manager].wall_ms?.median),
            rss: ratio(
              managers.lpm.max_rss_bytes?.median,
              managers[manager].max_rss_bytes?.median,
            ),
          },
        ]),
      ),
      lpm_to_bun_wall_ratio: ratio(managers.lpm.wall_ms?.median, managers.bun?.wall_ms?.median),
      lpm_to_bun_rss_ratio: ratio(
        managers.lpm.max_rss_bytes?.median,
        managers.bun?.max_rss_bytes?.median,
      ),
    };
  });
}

function summarizeFirewall(rows) {
  const reports = rows.filter((row) => row.firewall_validation?.status === 'validated-verdicts')
    .map((row) => row.firewall);
  return {
    verdict_samples: reports.length,
    up_to_date_samples: rows.filter((row) => row.firewall_validation?.status === 'up-to-date-after-validated-preparation').length,
    ...Object.fromEntries(['checked_count', 'allow_count', 'warn_count', 'block_count', 'unknown_count',
      'cache_hit_count', 'batch_ms', 'join_wait_ms', 'chunk_count', 'chunk_sum_ms', 'chunk_max_ms']
      .map((key) => [key, stats(reports.map((report) => report[key]))])),
    client_request_ms: stats(reports.map((report) => report.client?.requestMs)),
    worker_entitlement_ms: stats(reports.map((report) => report.worker?.entitlementMs)),
  };
}

function summarizeTiming(rows) {
  return SCENARIOS.flatMap((scenario) => timingManagers.map((manager) => {
    const group = rows.filter(
      (row) => row.scenario === scenario.id && row.manager === manager && row.ok && row.verification.ok,
    );
    const streamedPackages = {};
    for (const row of group) {
      const name = row.streamed_package ?? 'none';
      streamedPackages[name] = (streamedPackages[name] ?? 0) + 1;
    }
    return {
      scenario: scenario.id,
      manager,
      title: scenario.title,
      successful_samples: group.length,
      pipeline_wall_sum_ms: stats(group.map((row) => row.pipeline_wall_sum_ms)),
      pipeline_wall_max_ms: stats(group.map((row) => row.pipeline_wall_max_ms)),
      pipeline_wall_task_count: stats(group.map((row) => row.pipeline_wall_task_count)),
      stream_body_wall_ms: stats(group.map((row) => row.stream_body_wall_ms)),
      streaming_weight_requested: stats(
        group.map((row) => row.streaming_weight_requested),
      ),
      streaming_weight_acquired: stats(
        group.map((row) => row.streaming_weight_acquired),
      ),
      streaming_extract_permit_wait_ms: stats(
        group.map((row) => row.streaming_extract_permit_wait_ms),
      ),
      supplemental_permit_hold_ms: stats(
        group.map((row) => row.supplemental_permit_hold_ms),
      ),
      supplemental_permit_lease_expired: stats(
        group.map((row) => row.supplemental_permit_lease_expired),
      ),
      declared_unpacked_bytes: stats(group.map((row) => row.declared_unpacked_bytes)),
      actual_unpacked_bytes: stats(group.map((row) => row.actual_unpacked_bytes)),
      actual_to_declared_unpacked_ratio: stats(
        group.map((row) => row.actual_to_declared_unpacked_ratio),
      ),
      streamed_packages: streamedPackages,
    };
  }));
}

function stats(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b);
  if (sorted.length === 0) {
    return null;
  }
  const median = medianOfSorted(sorted);
  const deviations = sorted.map((value) => Math.abs(value - median)).sort((a, b) => a - b);
  return {
    count: sorted.length,
    min: sorted[0],
    median,
    p95: percentile(sorted, 0.95),
    max: sorted.at(-1),
    iqr: percentile(sorted, 0.75) - percentile(sorted, 0.25),
    mad: medianOfSorted(deviations),
  };
}

function medianOfSorted(sorted) {
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

function percentile(sorted, quantile) {
  return sorted[Math.ceil(quantile * sorted.length) - 1];
}

function renderMarkdown(plan, summary, timingSummary) {
  const lines = [
    '# Install benchmark',
    '',
    `- Attempts per manager/state: ${plan.samples}`,
    '- Wall-time, RSS, and node_modules entry statistics include successful installs only. Success counts appear for every manager/state.',
    `- Statistics: ${plan.statistics}`,
    `- Policy: ${plan.policy}`,
    ...(plan.min_release_age
      ? [`- Min release age: ${plan.min_release_age.raw} (${plan.min_release_age.seconds}s; LPM policy: ${plan.lpm_release_age_policy})`]
      : []),
    `- Manager order: random per comparison group and reversed in the next sample, seed \`${plan.order_seed}\` (${plan.manager_order})`,
    `- Fixture SHA-256: \`${plan.fixture.package_json_sha256}\`` +
      (plan.fixture.fixture_tree_sha256 ? ` (tree \`${plan.fixture.fixture_tree_sha256}\`)` : ''),
    ...(plan.fixture.workspace_packages?.length
      ? [`- Workspace packages: ${plan.fixture.workspace_packages.length} (${plan.fixture.workspace_packages.join(', ')})`]
      : []),
    ...(plan.fixture.stripped_project_scripts?.length
      ? [`- Stripped project install scripts: ${plan.fixture.stripped_project_scripts.join(', ')}`]
      : []),
    ...plan.managers.map((manager) => {
      const info = plan.manager_info[manager];
      const digest = info.binary_sha256 ? ` (\`${info.binary_sha256}\`)` : '';
      return `- ${manager}: ${info.version}${digest}`;
    }),
    `- Host: ${plan.cpu}, ${formatMiB(plan.total_memory_bytes)} RAM, ${plan.platform}` +
      (plan.work_filesystem ? `, filesystem ${plan.work_filesystem}` : ''),
    `- Timing: ${plan.timing_scope}`,
    `- Scripts: ${plan.script_policy}`,
    '',
    '| Scenario | Manager | Successes / attempts | Wall median / p95 | LPM/manager wall | RSS median / p95 | LPM/manager RSS | node_modules entries (median) | LPM resolve / fetch / link median |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const row of summary) {
    for (const [index, manager] of plan.managers.entries()) {
      const result = row.managers[manager];
      const timing =
        isLpmManager(manager)
          ? `${formatMs(result.resolve_ms?.median)} / ${formatMs(result.fetch_ms?.median)} / ${formatMs(result.link_ms?.median)}`
          : 'n/a';
      const attempts = result.unsupported_samples > 0 && result.successful_samples === 0
        ? 'unsupported'
        : `${result.successful_samples}/${plan.samples}`;
      lines.push(
        `| ${index === 0 ? `${row.title}<br><sub>${row.state}</sub>` : ''} | ${manager} | ${attempts} | ${wallCell(result.wall_ms)} | ${formatRatio(row.lpm_ratios[manager].wall)} | ${rssCell(result.max_rss_bytes)} | ${formatRatio(row.lpm_ratios[manager].rss)} | ${formatNumber(result.node_modules_entries?.median)} | ${timing} |`,
      );
    }
  }
  for (const manager of plan.managers.filter((manager) =>
    manager === 'lpm-monitor' || (manager === 'lpm' && ['monitor', 'enforce'].includes(plan.lpm_firewall_override)))) {
    lines.push('', `## LPM firewall diagnostics from scored samples (${manager})`, '',
      'Only validated requests contribute to these statistics. Unknown verdicts overlap the action counts.',
      'Up-to-date samples can skip requests after validated preparation. Request work can overlap download work.',
      'Workspace installs sum counts and work over their targets; batch and join wait take the slowest target.', '',
      '| Scenario | Verdict samples / up-to-date samples | Checked / allow / warn / block / unknown median | Cache hits median | Batch wall median / p95 | Join wait median / p95 | Chunk work median / p95 | Client request work median / p95 | Server entitlement work median / p95 |',
      '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const row of summary) {
      const result = row.managers[manager].firewall;
      const counts = ['checked_count', 'allow_count', 'warn_count', 'block_count', 'unknown_count']
        .map((key) => formatNumber(result[key]?.median)).join(' / ');
      lines.push(`| ${row.title} | ${result.verdict_samples} / ${result.up_to_date_samples} | ${counts} | ${formatNumber(result.cache_hit_count?.median)} | ${wallCell(result.batch_ms)} | ${wallCell(result.join_wait_ms)} | ${wallCell(result.chunk_sum_ms)} | ${wallCell(result.client_request_ms)} | ${wallCell(result.worker_entitlement_ms)} |`);
    }
  }
  lines.push(
    '',
    `## LPM timing diagnostics (${plan.timing_samples} samples, excluded from scored wall/RSS)`,
    '',
    '| Scenario | Manager | Pipeline / body wall median / p95 | Weight requested / acquired | Permit wait / supplemental hold | Lease expiries | Declared / actual unpacked | Streamed packages |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |',
  );
  for (const row of timingSummary) {
    lines.push(
      `| ${row.title} | ${row.manager} | pipeline ${wallCell(row.pipeline_wall_max_ms)}<br>body ${wallCell(row.stream_body_wall_ms)} | ${formatNumber(row.streaming_weight_requested?.median)} / ${formatNumber(row.streaming_weight_acquired?.median)} | ${formatMs(row.streaming_extract_permit_wait_ms?.median)} / ${formatMs(row.supplemental_permit_hold_ms?.median)} | ${formatNumber(row.supplemental_permit_lease_expired?.median)} | ${formatMiB(row.declared_unpacked_bytes?.median)} / ${formatMiB(row.actual_unpacked_bytes?.median)} (${formatRatio(row.actual_to_declared_unpacked_ratio?.median)}) | ${Object.entries(row.streamed_packages)
        .map(([name, count]) => `${name} ×${count}`)
        .join(', ')} |`,
    );
  }
  return `${lines.join('\n')}\n`;
}

function wallCell(value) {
  return value ? `${value.median} / ${value.p95} ms` : 'n/a';
}

function rssCell(value) {
  return value ? `${formatMiB(value.median)} / ${formatMiB(value.p95)}` : 'n/a';
}

function formatMiB(bytes) {
  return Number.isFinite(bytes) ? `${(bytes / 1024 / 1024).toFixed(1)} MiB` : 'n/a';
}

function formatMs(value) {
  return Number.isFinite(value) ? `${value.toFixed(1)} ms` : 'n/a';
}

function formatNumber(value) {
  return Number.isFinite(value) ? String(value) : 'n/a';
}

function ratio(numerator, denominator) {
  return Number.isFinite(numerator) && Number.isFinite(denominator) && denominator !== 0
    ? numerator / denominator
    : null;
}

function formatRatio(value) {
  return Number.isFinite(value) ? `${value.toFixed(2)}×` : 'n/a';
}

function timedCommand(command, outputPath) {
  if (!fs.existsSync('/usr/bin/time')) {
    return { command, enabled: false };
  }
  if (process.platform === 'darwin') {
    return { command: ['/usr/bin/time', '-l', '-o', outputPath, ...command], enabled: true };
  }
  if (process.platform === 'linux') {
    return { command: ['/usr/bin/time', '-v', '-o', outputPath, ...command], enabled: true };
  }
  return { command, enabled: false };
}

function parseMaxRssBytes(output, platform) {
  if (platform === 'darwin') {
    const match = output.match(/^\s*(\d+)\s+maximum resident set size\s*$/im);
    return match ? Number(match[1]) : undefined;
  }
  if (platform === 'linux') {
    const match = output.match(/^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$/im);
    return match ? Number(match[1]) * 1024 : undefined;
  }
  return undefined;
}

function parsePeakMemoryFootprintBytes(output, platform) {
  if (platform === 'darwin') {
    const match = output.match(/^\s*(\d+)\s+peak memory footprint\s*$/im);
    return match ? Number(match[1]) : undefined;
  }
  return undefined;
}

function parseJson(value) {
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function numberAt(value, keys) {
  let current = value;
  for (const key of keys) {
    current = current?.[key];
  }
  return Number.isFinite(current) ? current : undefined;
}

function streamedTaskCandidates(fetchTasks) {
  if (!fetchTasks || typeof fetchTasks !== 'object') return [];
  if (Array.isArray(fetchTasks.by_pipeline) && fetchTasks.by_pipeline.length > 0) {
    return fetchTasks.by_pipeline;
  }
  if (Array.isArray(fetchTasks.by_total)) {
    return fetchTasks.by_total.filter((row) => Number(row?.pipeline_wall_ms) > 0);
  }
  return [];
}

function streamedTask(value) {
  const candidates = [
    ...streamedTaskCandidates(value?.timing?.detail?.trace?.slow_packages?.fetch_tasks),
    ...streamedTaskCandidates(value?.timing?.speculative?.work?.slow_packages?.fetch_tasks),
  ];
  if (candidates.length === 0) return undefined;
  return candidates.reduce((best, row) =>
    (Number(row?.pipeline_wall_ms) || 0) > (Number(best?.pipeline_wall_ms) || 0) ? row : best,
  );
}

function streamedPackage(value) {
  return streamedTask(value)?.package;
}

function combineMetricSum(a, b) {
  if (a === undefined && b === undefined) return undefined;
  return (a ?? 0) + (b ?? 0);
}

function combineMetricMax(a, b) {
  if (a === undefined && b === undefined) return undefined;
  return Math.max(a ?? 0, b ?? 0);
}

function streamingPipelineMetrics(value) {
  const task = streamedTask(value);
  return {
    pipeline_wall_sum_ms: combineMetricSum(
      numberAt(value, ['timing', 'fetch_breakdown', 'pipeline_wall', 'sum_ms']),
      numberAt(value, ['timing', 'speculative', 'work', 'pipeline_wall', 'sum_ms']),
    ),
    pipeline_wall_task_count: combineMetricSum(
      numberAt(value, ['timing', 'fetch_breakdown', 'pipeline_wall', 'task_count']),
      numberAt(value, ['timing', 'speculative', 'work', 'pipeline_wall', 'task_count']),
    ),
    pipeline_wall_max_ms: combineMetricMax(
      numberAt(value, ['timing', 'fetch_breakdown', 'pipeline_wall', 'max_ms']),
      numberAt(value, ['timing', 'speculative', 'work', 'pipeline_wall', 'max_ms']),
    ),
    stream_body_wall_ms: numberAt(task, ['stream_body_wall_ms']),
    streaming_weight_requested: numberAt(task, ['streaming_weight_requested']),
    streaming_weight_acquired: numberAt(task, ['streaming_weight_acquired']),
    streaming_extract_permit_wait_ms: numberAt(task, ['extract_permit_wait_ms']),
    supplemental_permit_hold_ms: numberAt(task, ['supplemental_permit_hold_ms']),
    supplemental_permit_lease_expired:
      task?.supplemental_permit_lease_expired === true
        ? 1
        : task?.supplemental_permit_lease_expired === false
          ? 0
          : undefined,
    declared_unpacked_bytes: numberAt(task, ['declared_unpacked_bytes']),
    actual_unpacked_bytes: numberAt(task, ['unpacked_bytes']),
    actual_to_declared_unpacked_ratio: ratio(
      numberAt(task, ['unpacked_bytes']),
      numberAt(task, ['declared_unpacked_bytes']),
    ),
    streamed_package: task?.package,
  };
}

function rotate(values, offset) {
  return [...values.slice(offset), ...values.slice(0, offset)];
}

/**
 * Managers in a random order that is reproducible from `seed`.
 *
 * Each odd sample shuffles the comparison group and the following even sample
 * runs that shuffle in reverse. No manager systematically runs right after
 * another one that has just warmed shared upstream caches, and with an even
 * sample count every manager runs before each other manager equally often.
 */
function managerOrderFor(seed, phase, sample, scenarioId, managers = DEFAULT_MANAGERS) {
  if (phase !== 'scored' && phase !== 'timing') throw new Error(`unknown order phase: ${phase}`);
  if (!Number.isSafeInteger(sample) || sample < 1) throw new Error(`invalid sample: ${sample}`);
  if (!SCENARIO_POSITIONS.has(scenarioId)) throw new Error(`unknown scenario: ${scenarioId}`);
  const pair = Math.ceil(sample / 2);
  const random = seededUint32s(`${MANAGER_ORDER_SCHEME}:${seed}:${phase}:${pair}:${scenarioId}`);
  const order = [...managers];
  for (let index = order.length - 1; index > 0; index -= 1) {
    const swap = uniformBelow(random, index + 1);
    [order[index], order[swap]] = [order[swap], order[index]];
  }
  return sample % 2 === 0 ? order.reverse() : order;
}

/** An endless stream of uint32 values derived from SHA-256 of `key`. */
function* seededUint32s(key) {
  for (let block = 0; ; block += 1) {
    const digest = crypto.createHash('sha256').update(`${key}:${block}`).digest();
    for (let offset = 0; offset < digest.length; offset += 4) yield digest.readUInt32BE(offset);
  }
}

/** A uniform integer in [0, bound), rejecting values that would bias the modulo. */
function uniformBelow(random, bound) {
  const limit = 2 ** 32 - (2 ** 32 % bound);
  for (;;) {
    const value = random.next().value;
    if (value < limit) return value % bound;
  }
}

function newOrderSeed() {
  return crypto.randomBytes(16).toString('hex');
}

function projectDir(root) {
  return path.join(root, 'project');
}

function homeDir(root) {
  return path.join(root, 'home');
}

function lpmHomeDir(root) {
  return path.join(root, 'lpm-home');
}

function tail(value) {
  return value.trim().split('\n').slice(-20).join('\n');
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function sha1(value) {
  return crypto.createHash('sha1').update(value).digest('hex');
}

function writeJson(target, value) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, `${JSON.stringify(value, null, 2)}\n`);
}

function commandVersion(command) {
  const result = spawnSync(command, ['--version'], { encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(`could not read version from ${command}`);
  }
  return result.stdout.trim();
}

function describeManager(manager) {
  if (isLpmManager(manager)) {
    return {
      binary: lpmBin,
      binary_sha256: sha256(fs.readFileSync(lpmBin)),
      version: commandVersion(lpmBin),
    };
  }
  const binary = commandPath(managerBinary(manager));
  return {
    binary,
    binary_sha256: sha256(fs.readFileSync(binary)),
    version: manager === 'upm' ? installedPackageVersion(binary, 'upm') : commandVersion(binary),
  };
}

function managerBinary(manager) {
  return binaryOverrides[manager] ?? manager;
}

function baseManager(manager) {
  return manager === 'lpm-monitor' ? 'lpm' : manager;
}

function isLpmManager(manager) {
  return baseManager(manager) === 'lpm';
}

function firewallModeFor(manager) {
  return manager === 'lpm-monitor' ? 'monitor' : manager === 'lpm' ? lpmFirewallMode : undefined;
}

function installedPackageVersion(binary, name) {
  let directory = path.dirname(fs.realpathSync(binary));
  while (true) {
    const manifestPath = path.join(directory, 'package.json');
    if (fs.existsSync(manifestPath)) {
      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      if (manifest.name === name) return manifest.version;
    }
    const parent = path.dirname(directory);
    if (parent === directory) throw new Error(`package version missing for ${name}`);
    directory = parent;
  }
}

function commandPath(command) {
  const result = spawnSync('which', [command], { encoding: 'utf8' });
  if (result.status !== 0) {
    throw new Error(`missing command: ${command}`);
  }
  return result.stdout.trim();
}

function requireFile(target, label) {
  if (!fs.statSync(target, { throwIfNoEntry: false })?.isFile()) {
    throw new Error(`${label} missing: ${target}`);
  }
}

function positiveInteger(raw, flag) {
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${flag} must be a positive integer`);
  }
  return value;
}

function nonNegativeInteger(raw, flag) {
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${flag} must be a non-negative integer`);
  }
  return value;
}

function parseFirewallMode(raw) {
  if (raw !== undefined && !['off', 'monitor', 'enforce'].includes(raw)) {
    throw new Error('--lpm-firewall must be off, monitor, or enforce');
  }
  return raw;
}

function parseMinReleaseAge(raw) {
  if (raw === undefined) return null;
  const trimmed = String(raw).trim().toLowerCase();
  if (trimmed === '' || trimmed === 'off' || trimmed === '0') {
    return null;
  }
  const match = trimmed.match(/^(\d+)([smhd])?$/);
  if (!match) {
    throw new Error(`--min-release-age must be <N>d, <N>h, <N>m, <N>s, or plain seconds (got "${raw}")`);
  }
  const amount = Number(match[1]);
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    throw new Error(`--min-release-age must be a positive duration (got "${raw}")`);
  }
  const unit = match[2] ?? 's';
  const multiplier = { s: 1, m: 60, h: 3600, d: 86_400 }[unit];
  const seconds = amount * multiplier;
  if (!Number.isSafeInteger(seconds) || seconds <= 0) {
    throw new Error(`--min-release-age overflow: "${raw}"`);
  }
  return {
    raw: trimmed,
    seconds,
    minutes: seconds % 60 === 0 ? seconds / 60 : null,
    days: seconds % 86_400 === 0 ? seconds / 86_400 : null,
    fractional_days: seconds / 86_400,
    lpm_arg: unit === 's' ? String(seconds) : `${amount}${unit}`,
  };
}

function parseReleaseAgePolicy(raw, releaseAge) {
  if (raw !== undefined) {
    if (!['strict', 'direct'].includes(raw)) {
      throw new Error('--lpm-release-age-policy must be strict or direct');
    }
    return raw;
  }
  return releaseAge ? 'strict' : undefined;
}

function validateMinReleaseAgeManagers(selectedManagers, releaseAge) {
  if (!releaseAge) return;
  const unsupported = selectedManagers.filter((manager) => !MIN_RELEASE_AGE_MANAGERS.has(manager));
  if (unsupported.length > 0) {
    throw new Error(
      `--min-release-age is not supported for: ${unsupported.join(', ')} ` +
        `(supported: ${[...MIN_RELEASE_AGE_MANAGERS].join(', ')})`,
    );
  }
  if (
    releaseAge.minutes === null &&
    selectedManagers.some((manager) => ['pnpm', 'yarn', 'deno'].includes(baseManager(manager)))
  ) {
    throw new Error(
      `--min-release-age=${releaseAge.raw} must be a whole number of minutes when pnpm, yarn, or deno is included`,
    );
  }
  if (releaseAge.days === null && selectedManagers.some((manager) => baseManager(manager) === 'upm')) {
    throw new Error(`--min-release-age=${releaseAge.raw} must be a whole number of days when upm is included`);
  }
}

// An npm that doesn't know `min-release-age` warns about an unknown setting and
// installs without the cooldown (newer releases refuse the flag instead). A
// config file can't make a flag known, so the probe passes the flag to a dry
// run in an empty project, offline, with empty user and global configs.
function assertManagersHonorMinReleaseAge(selectedManagers, releaseAge, run = spawnSync) {
  if (!releaseAge || !selectedManagers.some((manager) => baseManager(manager) === 'npm')) return;
  const npm = managerBinary('npm');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-six-state-npm-probe-'));
  try {
    const project = path.join(home, 'project');
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, 'package.json'), '{}\n');
    const result = run(npm, NPM_RELEASE_AGE_PROBE_ARGS, {
      cwd: project,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        PATH: process.env.PATH,
        HOME: home,
        USERPROFILE: home,
        npm_config_userconfig: path.join(home, '.npmrc'),
        npm_config_globalconfig: path.join(home, '.npm-globalrc'),
        npm_config_cache: path.join(home, '.npm'),
      },
    });
    if (result.error) {
      throw new Error(`couldn't run ${npm} to check that it knows min-release-age: ${result.error.message}`);
    }
    // Older npm warns `Unknown cli config "--min-release-age"`; npm 12 lists the
    // flag under `Unknown cli flag:`. The probe passes no other unusual flag.
    const output = `${result.stderr ?? ''}\n${result.stdout ?? ''}`;
    if (/\bunknown\b/i.test(output) && output.includes('min-release-age')) {
      throw new Error(`${npm} doesn't know the min-release-age setting, so it would install without the cooldown`);
    }
    if (result.status !== 0) {
      throw new Error(
        `${npm} install --dry-run exited with ${result.status ?? result.signal} while checking min-release-age: ${tail(result.stderr ?? '')}`,
      );
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

function parseScenarioList(raw) {
  if (raw === undefined) {
    return DEFAULT_SCENARIOS;
  }
  const trimmed = String(raw).trim();
  if (trimmed === 'default') return DEFAULT_SCENARIOS;
  if (trimmed === 'all') return ALL_SCENARIOS;
  const requested = trimmed
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  if (requested.length === 0) {
    throw new Error('--scenarios must not be empty');
  }
  if (new Set(requested).size !== requested.length) {
    throw new Error('--scenarios must not contain duplicates');
  }
  return requested.map((id) => {
    const scenario = SCENARIOS_BY_ID.get(id);
    if (!scenario) {
      throw new Error(`unsupported scenario: ${id} (supported: ${ALL_SCENARIOS.map((item) => item.id).join(', ')})`);
    }
    return scenario;
  });
}

function parseVerifyModules(rawList) {
  if (!Array.isArray(rawList) || rawList.length === 0) return [];
  const out = [];
  for (const raw of rawList) {
    for (const part of String(raw).split(',')) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function isHostSharedLinuxFilesystem(fsType) {
  return typeof fsType === 'string' && HOST_SHARED_LINUX_FS_RE.test(fsType.trim());
}

function detectFilesystemType(targetPath) {
  let probe = path.resolve(targetPath);
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    probe = parent;
  }
  if (process.platform === 'linux') {
    const res = spawnSync('df', ['-PT', probe], { encoding: 'utf8', timeout: 5000 });
    if (res.status === 0) {
      const lines = res.stdout.trim().split('\n');
      if (lines.length >= 2) {
        const cols = lines[1].trim().split(/\s+/);
        if (cols[1]) return cols[1];
      }
    }
    return undefined;
  }
  if (process.platform === 'darwin') {
    const dfRes = spawnSync('df', ['-P', probe], { encoding: 'utf8', timeout: 5000 });
    if (dfRes.status === 0) {
      const lines = dfRes.stdout.trim().split('\n');
      if (lines.length >= 2) {
        const match = lines[1].match(/\s(\/.*)$/);
        const mountPoint = match?.[1]?.trim();
        if (mountPoint) {
          const mountRes = spawnSync('mount', [], { encoding: 'utf8', timeout: 5000 });
          if (mountRes.status === 0) {
            for (const line of mountRes.stdout.split('\n')) {
              const idx = line.indexOf(` on ${mountPoint} (`);
              if (idx !== -1) {
                const rest = line.slice(idx + ` on ${mountPoint} (`.length);
                const fsType = rest.split(/[,)]/)[0]?.trim();
                if (fsType) return fsType;
              }
            }
          }
        }
      }
    }
    return undefined;
  }
  return undefined;
}

function parseManagerList(raw) {
  const requested = raw
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  if (requested.length === 0) {
    throw new Error('--managers must not be empty');
  }
  if (new Set(requested).size !== requested.length) {
    throw new Error('--managers must not contain duplicates');
  }
  for (const manager of requested) {
    if (!SUPPORTED_MANAGERS.includes(manager)) {
      throw new Error(`unsupported manager: ${manager}`);
    }
  }
  return requested;
}

/** The load averages, or null where the platform has none (Node reports zeros on Windows). */
function currentLoadAverage(platform = process.platform) {
  return platform === 'win32' ? null : os.loadavg();
}

/** 15% of the logical CPUs, and at least 1. */
function defaultMaxLoad(cpuCount) {
  return Math.max(1, Math.round(cpuCount * 15) / 100);
}

// Scored samples compare a few hundred milliseconds; other work on the machine
// moves them by more than that. A run started right after another harness run
// finds the load still high from that run's installs, so wait for it to fall.
function awaitQuietMachine(args, {
  platform = process.platform,
  readLoad1 = () => os.loadavg()[0],
  sleep = sleepMs,
  now = () => performance.now(),
  cpuCount = os.availableParallelism(),
  log = (message) => console.log(message),
} = {}) {
  const maxLoad = args.maxLoad === undefined ? defaultMaxLoad(cpuCount) : Number(args.maxLoad);
  if (!Number.isFinite(maxLoad) || maxLoad <= 0) {
    throw new Error(`--max-load must be a positive number, got ${args.maxLoad}`);
  }
  const waitSecs = nonNegativeInteger(args.loadWaitSecs ?? String(DEFAULT_LOAD_WAIT_SECS), '--load-wait-secs');
  const guard = { max_load: maxLoad, load_wait_secs: waitSecs, allow_loaded: Boolean(args.allowLoaded) };
  if (platform === 'win32') return { ...guard, status: 'unavailable', load1: null, waited_ms: 0 };
  let load1 = readLoad1();
  if (args.allowLoaded) return { ...guard, status: 'allowed', load1, waited_ms: 0 };
  if (load1 <= maxLoad) return { ...guard, status: 'quiet', load1, waited_ms: 0 };
  const started = now();
  const deadline = started + waitSecs * 1000;
  log(`waiting up to ${waitSecs}s for the 1-minute load (${load1.toFixed(2)}) to fall to ${maxLoad}`);
  while (load1 > maxLoad) {
    const remaining = deadline - now();
    if (remaining <= 0) {
      throw new Error(
        `the machine is busy (1-minute load ${load1.toFixed(2)} > ${maxLoad} after ${waitSecs}s); let it settle, raise --max-load, or pass --allow-loaded`,
      );
    }
    sleep(Math.min(LOAD_POLL_MS, remaining));
    load1 = readLoad1();
  }
  return { ...guard, status: 'settled', load1, waited_ms: Math.round(now() - started) };
}

function parseArgs(values) {
  const out = {};
  for (let index = 0; index < values.length; index += 1) {
    const argument = values[index];
    if (argument === '--help' || argument === '-h') {
      out.help = true;
      continue;
    }
    if (argument === '--self-test') {
      out.selfTest = true;
      continue;
    }
    if (argument === '--allow-loaded') {
      out.allowLoaded = true;
      continue;
    }
    if (argument === '--keep-work') {
      out.keepWork = true;
      continue;
    }
    if (argument === '--resume') {
      out.resume = true;
      continue;
    }
    if (argument === '--keep-project-scripts') {
      out.keepProjectScripts = true;
      continue;
    }
    if (argument === '--lpm-no-engine-strict') {
      out.lpmNoEngineStrict = true;
      continue;
    }
    if (argument === '--verify-module') {
      if (values[index + 1] === undefined) {
        throw new Error(`unsupported or incomplete argument: ${argument}`);
      }
      out.verifyModule = out.verifyModule ?? [];
      out.verifyModule.push(values[index + 1]);
      index += 1;
      continue;
    }
    const key = {
      '-n': 'samples',
      '--samples': 'samples',
      '--timing-samples': 'timingSamples',
      '--managers': 'managers',
      '--manager-bins': 'managerBins',
      '--lpm-bin': 'lpmBin',
      '--lpm-firewall': 'lpmFirewall',
      '--min-release-age': 'minReleaseAge',
      '--lpm-release-age-policy': 'lpmReleaseAgePolicy',
      '--scenarios': 'scenarios',
      '--stale-age-secs': 'staleAgeSecs',
      '--max-load': 'maxLoad',
      '--load-wait-secs': 'loadWaitSecs',
      '--settle-ms': 'settleMs',
      '--fixture': 'fixture',
      '--output': 'output',
      '--work-dir': 'workDir',
      '--timeout-ms': 'timeoutMs',
      '--order-seed': 'orderSeed',
    }[argument];
    if (!key || values[index + 1] === undefined) {
      throw new Error(`unsupported or incomplete argument: ${argument}`);
    }
    out[key] = values[index + 1];
    index += 1;
  }
  return out;
}

function selfTest() {
  const healthyFirewall = { enabled: true, mode: 'monitor', checked_count: 2,
    allow_count: 1, warn_count: 1, block_count: 0, unknown_count: 1,
    rpc_failed: false, offline_skipped: false };
  const firewallResult = (changes = {}) => ({ security: { firewall: { ...healthyFirewall, ...changes } } });
  assert.equal(verifyFirewall(firewallResult(), 'lpm', 'monitor').ok, true);
  assert.equal(verifyFirewall({ firewall: healthyFirewall }, 'lpm', 'monitor').ok, true);
  assert.equal(verifyFirewall(firewallResult({ mode: 'enforce' }), 'lpm', 'enforce').ok, true);
  for (const changes of [{ rpc_failed: true }, { offline_skipped: true }, { enabled: false },
    { mode: 'off' }, { checked_count: 0 }, { allow_count: 0 }, { unknown_count: -1 },
    { allow_count: '1' }, { rpc_failed: undefined }, { checked_count: NaN }, { unknown_count: 3 }]) {
    assert.equal(verifyFirewall(firewallResult(changes), 'lpm', 'monitor').ok, false, JSON.stringify(changes));
  }
  assert.equal(verifyFirewall(null, 'lpm', 'monitor').ok, false);
  assert.equal(verifyFirewall(null, 'bun', 'monitor').ok, true);
  assert.equal(verifyFirewall(null, 'lpm', 'off').ok, true);
  assert.equal(verifyFirewall(null, 'lpm', undefined).ok, true);
  assert.equal(verifyFirewall({ up_to_date: true }, 'lpm', 'monitor', true).ok, true);
  assert.equal(verifyFirewall({ up_to_date: true }, 'lpm', 'monitor', false).ok, false);
  assert.equal(verifyFirewall({ up_to_date: true, ...firewallResult({ rpc_failed: true }) }, 'lpm', 'monitor', true).ok, false);
  const firewallSummary = summarizeFirewall([
    { firewall: { ...healthyFirewall, batch_ms: 10 }, firewall_validation: { status: 'validated-verdicts' } },
    { firewall: { ...healthyFirewall, batch_ms: 20 }, firewall_validation: { status: 'validated-verdicts' } },
    { firewall_validation: { status: 'up-to-date-after-validated-preparation' } },
    { firewall: { batch_ms: 1000 }, firewall_validation: { ok: false } },
  ]);
  assert.equal(firewallSummary.verdict_samples, 2);
  assert.equal(firewallSummary.up_to_date_samples, 1);
  assert.equal(firewallSummary.batch_ms.median, 15);
  assert.equal(firewallSummary.client_request_ms, null);
  assert.deepEqual(parseArgs(['--lpm-firewall', 'monitor']), { lpmFirewall: 'monitor' });
  assert.equal(parseFirewallMode(undefined), undefined);
  assert.equal(parseFirewallMode('monitor'), 'monitor');
  assert.throws(() => parseFirewallMode('invalid'), /--lpm-firewall/);
  assert.equal(managerEnv('lpm', '/tmp/test-firewall', false, 'monitor').LPM_NPM_FIREWALL, 'monitor');
  assert.equal(managerEnv('bun', '/tmp/test-firewall', false, 'monitor').LPM_NPM_FIREWALL, undefined);
  assert.equal(managerEnv('lpm', '/tmp/test-firewall', false, undefined).LPM_NPM_FIREWALL, undefined);
  if (process.platform !== 'win32' && fs.existsSync('/usr/bin/time')) {
    const originalKill = process.kill;
    try {
      process.kill = () => { throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' }); };
      assert.equal(processGroupExists(-2147483647), false, 'EPERM must not report a departed group as alive');
      const ownGroup = Number(spawnSync('ps', ['-o', 'pgid=', '-p', String(process.pid)], { encoding: 'utf8' }).stdout.trim());
      assert.ok(ownGroup > 0);
      assert.equal(processGroupExists(-ownGroup), true, 'EPERM must not hide live group members');
    } finally {
      process.kill = originalKill;
    }
    let childPid;
    try {
      // Long enough for Node to start and print its pid on a loaded machine.
      const { result } = runOwnedCommand(['/usr/bin/time', process.execPath, '-e',
        'process.on("SIGTERM", () => {}); console.log(process.pid); setInterval(() => {}, 1000);'],
      { encoding: 'utf8', timeout: 2_000 });
      childPid = Number(result.stdout.trim());
      assert.ok(Number.isInteger(childPid) && childPid > 0, 'timeout fixture started its child');
      assert.equal(result.error?.code, 'ETIMEDOUT');
      let alive = true;
      const deadline = Date.now() + 1000;
      while (alive && Date.now() < deadline) {
        try { process.kill(childPid, 0); } catch (error) {
          if (error.code !== 'ESRCH') throw error;
          alive = false;
        }
        if (alive) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      }
      assert.equal(alive, false, 'a timeout must terminate the child of the timing wrapper');
    } finally {
      if (Number.isInteger(childPid) && childPid > 0) {
        try { process.kill(childPid, 'SIGKILL'); } catch (error) {
          if (error.code !== 'ESRCH') throw error;
        }
      }
    }
  }
  assert.deepEqual(parseArgs(['--resume']), { resume: true });
  const partialSummary = renderMarkdown({
    samples: 10, managers: ['lpm'], manager_info: { lpm: { version: 'test' } }, fixture: {},
    manager_order: MANAGER_ORDER_SCHEME, order_seed: 'report-seed',
  }, [{ managers: { lpm: { successful_samples: 9 } }, lpm_ratios: { lpm: {} } }], []);
  assert.match(partialSummary, /9\/10/, 'the report must show successful attempts separately');
  assert.match(partialSummary, /seed `report-seed` \(shuffle-reverse-pairs-v1\)/, 'the report must name the order seed');
  const resumablePlan = {
    samples: 10, timing_samples: 3, managers: ['lpm', 'vlt'], work_directory: '/tmp/test-run',
    fixture: { package_json_sha256: 'fixture' }, manager_info: { lpm: { binary_sha256: 'binary' } },
    policy: 'defaults', statistics: 'median', scenarios: SCENARIOS,
    manager_order: MANAGER_ORDER_SCHEME, order_seed: 'plan-seed',
  };
  assert.doesNotThrow(() => assertResumeCompatible(resumablePlan, structuredClone(resumablePlan)));
  assert.throws(() => assertResumeCompatible(resumablePlan, { ...resumablePlan, samples: 9 }));
  assert.throws(() => assertResumeCompatible(resumablePlan, { ...resumablePlan, order_seed: 'other-seed' }));
  const rotatedPlan = { ...resumablePlan, manager_order: undefined, order_seed: undefined };
  assert.throws(() => assertResumeCompatible(rotatedPlan, resumablePlan), /manager_order/);
  assert.throws(() => assertResumeCompatible(resumablePlan, { ...resumablePlan, manager_info: {} }));
  assert.throws(() => assertResumeCompatible(resumablePlan, { ...resumablePlan, lpm_firewall_override: 'monitor' }));
  assert.throws(() => assertResumeCompatible(resumablePlan, { ...resumablePlan, firewall_validation: 'successful-verdicts-and-preparation-v1' }));
  const resumedRows = [{ sample: 1, scenario: 'first-install', manager: 'lpm' }];
  assert.equal(completedCells(resumedRows, ['lpm'], 10).has('1:first-install:lpm'), true);
  assert.throws(() => completedCells([...resumedRows, ...resumedRows], ['lpm'], 10), /duplicate/);
  assert.throws(() => completedCells([{ ...resumedRows[0], sample: 11 }], ['lpm'], 10), /invalid/);
  assert.deepEqual(rotate([1, 2, 3], 1), [2, 3, 1]);
  assert.deepEqual(stats([1, 2, 3, 4, 100]), {
    count: 5,
    min: 1,
    median: 3,
    p95: 100,
    max: 100,
    iqr: 2,
    mad: 1,
  });
  assert.equal(parseMaxRssBytes('  12345  maximum resident set size\n', 'darwin'), 12345);
  assert.equal(
    parsePeakMemoryFootprintBytes('  987654  peak memory footprint\n', 'darwin'),
    987_654,
  );
  assert.equal(
    parsePeakMemoryFootprintBytes('  987654  peak memory footprint\n', 'linux'),
    undefined,
  );
  assert.equal(
    parseMaxRssBytes('Maximum resident set size (kbytes): 12345\n', 'linux'),
    12_641_280,
  );
  assert.equal(
    streamingPipelineMetrics({
      timing: {
        fetch_breakdown: { pipeline_wall: { task_count: 0, sum_ms: 0, max_ms: 0 } },
        speculative: {
          work: {
            pipeline_wall: { task_count: 1, sum_ms: 1011, max_ms: 1011 },
            slow_packages: {
              fetch_tasks: {
                by_pipeline: [
                  {
                    package: 'next@16.4.6',
                    pipeline_wall_ms: 1011,
                    stream_body_wall_ms: 982,
                    streaming_weight_requested: 2,
                    streaming_weight_acquired: 2,
                    declared_unpacked_bytes: 192293410,
                    unpacked_bytes: 192293410,
                  },
                ],
              },
            },
          },
        },
        detail: { trace: { slow_packages: { fetch_tasks: { by_pipeline: [] } } } },
      },
    }).streamed_package,
    'next@16.4.6',
  );
  assert.equal(ratio(20, 10), 2);
  assert.deepEqual(
    streamingPipelineMetrics({
      timing: {
        fetch_breakdown: {
          pipeline_wall: { task_count: 1, sum_ms: 17, max_ms: 17 },
          extract_permit_wait: { max_ms: 2 },
          streaming_admission: {
            requested_weight_max: 3,
            acquired_weight_max: 2,
            supplemental_hold_max_ms: 16,
            supplemental_lease_expired_count: 0,
          },
        },
        detail: {
          trace: {
            slow_packages: {
              fetch_tasks: {
                by_pipeline: [
                  {
                    package: 'next@16.3.2',
                    pipeline_wall_ms: 17,
                    stream_body_wall_ms: 15,
                    extract_permit_wait_ms: 2,
                    streaming_weight_requested: 3,
                    streaming_weight_acquired: 2,
                    declared_unpacked_bytes: 100,
                    unpacked_bytes: 120,
                    supplemental_permit_hold_ms: 16,
                    supplemental_permit_lease_expired: false,
                  },
                ],
              },
            },
          },
        },
      },
    }),
    {
      pipeline_wall_sum_ms: 17,
      pipeline_wall_task_count: 1,
      pipeline_wall_max_ms: 17,
      stream_body_wall_ms: 15,
      streaming_weight_requested: 3,
      streaming_weight_acquired: 2,
      streaming_extract_permit_wait_ms: 2,
      supplemental_permit_hold_ms: 16,
      supplemental_permit_lease_expired: 0,
      declared_unpacked_bytes: 100,
      actual_unpacked_bytes: 120,
      actual_to_declared_unpacked_ratio: 1.2,
      streamed_package: 'next@16.3.2',
    },
  );
  assert.equal(
    streamedPackage({
      timing: {
        detail: {
          trace: {
            slow_packages: {
              fetch_tasks: {
                by_pipeline: [{ package: 'tiny@1.0.0', pipeline_wall_ms: 0 }],
              },
            },
          },
        },
      },
    }),
    'tiny@1.0.0',
  );
  assert.equal(managerEnv('lpm', '/tmp/lpm-bench-self-test').LPM_TIMING_DETAIL, undefined);
  assert.equal(
    managerEnv('lpm', '/tmp/lpm-bench-self-test', true).LPM_TIMING_DETAIL,
    'trace',
  );
  assert.equal(
    managerEnv('npm', '/tmp/lpm-bench-self-test').NPM_CONFIG_CACHE,
    '/tmp/lpm-bench-self-test/home/.npm',
  );
  assert.equal(
    dependencyCacheDir('pnpm', '/tmp/lpm-bench-self-test'),
    '/tmp/lpm-bench-self-test/home/.pnpm-store',
  );
  assert.deepEqual(managerLockfileNames('pnpm'), ['pnpm-lock.yaml']);
  assert.deepEqual(managerLockfileNames('npm'), ['package-lock.json', 'npm-shrinkwrap.json']);
  assert.deepEqual(parseManagerList(SUPPORTED_MANAGERS.join(',')), SUPPORTED_MANAGERS);
  assert.throws(() => parseManagerList('lpm,lpm'), /duplicates/);
  assert.throws(() => parseManagerList('lpm,missing'), /unsupported manager/);
  assert.deepEqual(installCommand('bun', '/tmp/lpm-bench-self-test', false), [
    'bun',
    'install',
    '--ignore-scripts',
  ]);
  assert.deepEqual(installCommand('pnpm', '/tmp/lpm-bench-self-test', false), [
    'pnpm',
    'install',
    '--ignore-scripts',
    '--reporter',
    'silent',
    '--store-dir',
    '/tmp/lpm-bench-self-test/home/.pnpm-store',
  ]);
  assert.equal(SCENARIOS.length, 6);
  const seed = 'self-test-seed';
  for (const scenario of SCENARIOS) {
    const orders = Array.from({ length: 400 }, (_, sampleIndex) =>
      managerOrderFor(seed, 'scored', sampleIndex + 1, scenario.id, SUPPORTED_MANAGERS),
    );
    for (const order of orders) {
      assert.deepEqual([...order].sort(), [...SUPPORTED_MANAGERS].sort(), `${scenario.id} order must be a permutation`);
    }
    for (let index = 0; index < orders.length; index += 2) {
      assert.deepEqual(orders[index + 1], [...orders[index]].reverse(), `${scenario.id} even samples must reverse the odd sample`);
    }
    assert.deepEqual(
      managerOrderFor(seed, 'scored', 7, scenario.id, SUPPORTED_MANAGERS),
      orders[6],
      `${scenario.id} order must be reproducible from its seed`,
    );
    assert.ok(new Set(orders.map((order) => order.join('-'))).size > 390, `${scenario.id} orders must vary`);
    for (const earlier of SUPPORTED_MANAGERS) {
      for (const later of SUPPORTED_MANAGERS) {
        if (earlier === later) continue;
        const count = orders.filter((order) => order.indexOf(earlier) < order.indexOf(later)).length;
        assert.equal(count, 200, `${scenario.id} ${earlier} must run before ${later} in half the samples`);
      }
    }
    const shuffled = orders.filter((_, index) => index % 2 === 0);
    for (const manager of SUPPORTED_MANAGERS) {
      for (let position = 0; position < SUPPORTED_MANAGERS.length; position += 1) {
        const count = shuffled.filter((order) => order[position] === manager).length;
        assert.ok(count >= 5 && count <= 40, `${scenario.id} ${manager} at position ${position}: ${count}/200`);
      }
    }
    assert.notDeepEqual(
      managerOrderFor(seed, 'timing', 1, scenario.id, SUPPORTED_MANAGERS),
      orders[0],
      `${scenario.id} timing samples must draw their own orders`,
    );
  }
  assert.notDeepEqual(
    managerOrderFor('seed-a', 'scored', 1, 'first-install', SUPPORTED_MANAGERS),
    managerOrderFor('seed-b', 'scored', 1, 'first-install', SUPPORTED_MANAGERS),
  );
  assert.throws(() => managerOrderFor(seed, 'scored', 1, 'missing'), /unknown scenario/);
  assert.throws(() => managerOrderFor(seed, 'warmup', 1, 'first-install'), /unknown order phase/);
  assert.throws(() => managerOrderFor(seed, 'scored', 0, 'first-install'), /invalid sample/);
  assert.match(newOrderSeed(), /^[0-9a-f]{32}$/);
  assert.equal(parseArgs(['--order-seed', 'abc']).orderSeed, 'abc');
  assert.equal(stats([1, 2, 3, 10]).median, 2.5);
  assert.deepEqual(backgroundWorkerPids(
    '  31 /node /tools/vlt/registry-client-src-revalidate.js\n  32 /node /other/vlt/registry-client-src-revalidate.js\n  33 /node /tools/vlt/vlt.js\n',
    '/tools/vlt',
  ), [31]);
  assert.deepEqual(backgroundWorkerPids(
    '  41 vlt-cache-revalidate\n  42 vlt-cache-unzip\n  43 vlt-security-archive-update\n  44 unrelated-vlt-cache-unzip\n',
    '/tools/vlt',
  ), [41, 42, 43]);
  assert.equal(stats([1, 2, 3, 10]).p95, 10);
  assert.deepEqual(managerLockfileNames('nub'), ['nub.lock']);
  assert.deepEqual(managerLockfileNames('yarn'), ['yarn.lock']);
  assert.equal(managerEnv('yarn', '/tmp/lpm-bench-self-test').YARN_NODE_LINKER, 'node-modules');
  assert.equal(managerEnv('yarn', '/tmp/lpm-bench-self-test').YARN_ENABLE_SCRIPTS, 'false');
  assert.equal(managerEnv('yarn', '/tmp/lpm-bench-self-test').YARN_NPM_MINIMAL_AGE_GATE, undefined);
  assert.equal(installCommand('npm', '/tmp/lpm-bench-self-test', false).includes('--no-audit'), false);
  const cacheTestRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-six-state-cache-test-'));
  try {
    for (const manager of SUPPORTED_MANAGERS) {
      const root = path.join(cacheTestRoot, manager);
      for (const target of dependencyCacheDirs(manager, root)) {
        fs.mkdirSync(target, { recursive: true });
        fs.writeFileSync(path.join(target, 'cache-entry'), 'cached');
      }
      assert.equal(dependencyCachePresent(manager, root), true);
      const runtimeCache = path.join(homeDir(root), '.cache', 'nub', 'runtime-fixture');
      fs.mkdirSync(runtimeCache, { recursive: true });
      const store = path.join(lpmHomeDir(root), 'store');
      fs.mkdirSync(store, { recursive: true });
      fs.writeFileSync(path.join(store, 'package-entry'), 'installed');
      clearDependencyCache(manager, root);
      assert.equal(dependencyCachePresent(manager, root), false, `${manager} cache removal`);
      assert.equal(fs.existsSync(runtimeCache), true, `${manager} runtime remains`);
      assert.equal(hasEntries(store), true, 'installed LPM backing store remains');
      clearAllDependencyState(manager, root);
      if (isLpmManager(manager)) assert.equal(hasEntries(store), false);
    }
  } finally {
    fs.rmSync(cacheTestRoot, { recursive: true, force: true });
  }
  const expectedStates = {
    'first-install': { lockfile: false, node_modules: false, cache: false },
    'fresh-checkout-warm-cache': { lockfile: false, node_modules: false, cache: true },
    'stale-cache-warm': { lockfile: false, node_modules: false, cache: true },
    'expired-metadata-warm': { lockfile: false, node_modules: false, cache: true },
    'ci-cold-cache': { lockfile: true, node_modules: false, cache: false },
    'ci-warm-cache': { lockfile: true, node_modules: false, cache: true },
    'installed-cache-gone': { lockfile: true, node_modules: true, cache: false },
    'up-to-date': { lockfile: true, node_modules: true, cache: true },
  };
  for (const manager of SUPPORTED_MANAGERS) {
    for (const scenario of ALL_SCENARIOS) {
      const expected = expectedStates[scenario.id];
      assertScenarioState(manager, scenario.id, {
        ...expected,
        metadata_entries_aged: CACHE_AGE_SCENARIOS.has(scenario.id) ? 1 : undefined,
        installed_resolves: expected.node_modules,
        package_store:
          isLpmManager(manager) && !['first-install', 'ci-cold-cache'].includes(scenario.id),
      });
    }
  }
  assert.throws(
    () =>
      assertScenarioState('lpm', 'stale-cache-warm', {
        ...expectedStates['stale-cache-warm'],
        cache_aged_files: 40,
        metadata_entries_aged: 0,
        installed_resolves: false,
        package_store: true,
      }),
    /age at least one/,
  );
  assert.throws(
    () =>
      assertScenarioState('lpm', 'installed-cache-gone', {
        ...expectedStates['installed-cache-gone'],
        installed_resolves: false,
        package_store: true,
      }),
    /installed graph validity/,
  );

  // Release-age parsing, validation, and command/env mapping.
  assert.equal(parseMinReleaseAge(undefined), null);
  assert.equal(parseMinReleaseAge('off'), null);
  assert.equal(parseMinReleaseAge('0'), null);
  assert.deepEqual(parseMinReleaseAge('7d'),
    { raw: '7d', seconds: 604_800, minutes: 10_080, days: 7, fractional_days: 7, lpm_arg: '7d' });
  assert.deepEqual(parseMinReleaseAge('1d'),
    { raw: '1d', seconds: 86_400, minutes: 1_440, days: 1, fractional_days: 1, lpm_arg: '1d' });
  assert.deepEqual(parseMinReleaseAge('12h'),
    { raw: '12h', seconds: 43_200, minutes: 720, days: null, fractional_days: 0.5, lpm_arg: '12h' });
  assert.deepEqual(parseMinReleaseAge('90s'),
    { raw: '90s', seconds: 90, minutes: null, days: null, fractional_days: 90 / 86_400, lpm_arg: '90' });
  assert.throws(() => parseMinReleaseAge('7w'), /--min-release-age/);
  assert.equal(parseReleaseAgePolicy(undefined, parseMinReleaseAge('7d')), 'strict');
  assert.equal(parseReleaseAgePolicy('direct', parseMinReleaseAge('7d')), 'direct');
  assert.equal(parseReleaseAgePolicy(undefined, null), undefined);
  assert.throws(() => parseReleaseAgePolicy('transitive', null), /--lpm-release-age-policy/);
  assert.doesNotThrow(() =>
    validateMinReleaseAgeManagers(['lpm', 'lpm-monitor', 'bun', 'pnpm', 'npm', 'nub', 'deno', 'upm', 'yarn'], parseMinReleaseAge('7d')),
  );
  assert.throws(() => validateMinReleaseAgeManagers(['lpm', 'vlt'], parseMinReleaseAge('7d')), /not supported for: vlt/);
  assert.throws(() => validateMinReleaseAgeManagers(['lpm', 'pnpm'], parseMinReleaseAge('90s')), /whole number of minutes/);
  assert.throws(() => validateMinReleaseAgeManagers(['lpm', 'upm'], parseMinReleaseAge('12h')), /whole number of days/);
  // npm takes fractional days and nub takes seconds, so neither needs a whole unit.
  assert.doesNotThrow(() => validateMinReleaseAgeManagers(['lpm', 'npm', 'nub'], parseMinReleaseAge('90s')));
  assert.deepEqual(
    installCommand('npm', '/tmp/lpm-bench-self-test', false, { releaseAge: parseMinReleaseAge('12h') }).slice(-2),
    ['--min-release-age', '0.5'],
  );
  assert.deepEqual(
    installCommand('nub', '/tmp/lpm-bench-self-test', false, { releaseAge: parseMinReleaseAge('90s') }).slice(-2),
    ['--minimum-release-age', '90s'],
  );
  // The npm probe passes the flag to a dry run that reads no config file.
  const probeCalls = [];
  const fakeNpm = (result) => (command, args, options) => {
    probeCalls.push({ args, options, project: fs.readFileSync(path.join(options.cwd, 'package.json'), 'utf8') });
    return result;
  };
  assertManagersHonorMinReleaseAge(['lpm', 'npm'], parseMinReleaseAge('7d'),
    fakeNpm({ status: 0, stdout: 'up to date in 214ms', stderr: '' }));
  const [probe] = probeCalls;
  assert.deepEqual(probe.args.slice(0, 3), ['install', '--dry-run', '--offline']);
  assert.deepEqual(probe.args.slice(-2), ['--min-release-age', '1']);
  assert.equal(probe.project, '{}\n', 'the probe runs in an empty project, so no project .npmrc applies');
  assert.ok(probe.options.cwd.startsWith(probe.options.env.HOME));
  for (const key of ['npm_config_userconfig', 'npm_config_globalconfig', 'npm_config_cache']) {
    assert.ok(probe.options.env[key].startsWith(probe.options.env.HOME), `${key} must point into the empty home`);
  }
  assert.equal(fs.existsSync(probe.options.env.HOME), false, 'the probe removes its home');
  assert.throws(() => assertManagersHonorMinReleaseAge(['npm'], parseMinReleaseAge('7d'),
    fakeNpm({ error: new Error('spawn npm ENOENT'), status: null, stdout: undefined })), /couldn't run npm .*ENOENT/);
  assert.throws(() => assertManagersHonorMinReleaseAge(['npm'], parseMinReleaseAge('7d'),
    fakeNpm({ status: 1, stdout: '', stderr: 'npm error code ENOSPC' })), /exited with 1 .*ENOSPC/);
  assert.throws(() => assertManagersHonorMinReleaseAge(['npm'], parseMinReleaseAge('7d'), fakeNpm({ status: 1, stdout: '',
    stderr: 'npm error code EUNKNOWNCONFIG\nnpm error Unknown cli flag:\nnpm error   - --min-release-age\n' })),
  /doesn't know the min-release-age setting/, 'a newer npm refuses a flag it doesn\u2019t know');
  assert.throws(() => assertManagersHonorMinReleaseAge(['npm'], parseMinReleaseAge('7d'), fakeNpm({ status: 0, stdout: 'up to date',
    stderr: 'npm warn Unknown cli config "--min-release-age". This will stop working in the next major version of npm.\n' })),
  /doesn't know the min-release-age setting/, 'an older npm warns and carries on without the cooldown');
  probeCalls.length = 0;
  assertManagersHonorMinReleaseAge(['lpm', 'bun'], parseMinReleaseAge('7d'), fakeNpm({ status: 1 }));
  assertManagersHonorMinReleaseAge(['npm'], null, fakeNpm({ status: 1 }));
  assert.equal(probeCalls.length, 0, 'the probe runs only for npm under a release age');
  assert.equal(hasSupportedCell('npm', [SCENARIOS_BY_ID.get('expired-metadata-warm')]), true);
  assert.equal(hasSupportedCell('aube', [SCENARIOS_BY_ID.get('expired-metadata-warm')]), false);
  assert.equal(hasSupportedCell('aube', [SCENARIOS_BY_ID.get('expired-metadata-warm'), SCENARIOS_BY_ID.get('ci-warm-cache')]), true);
  assert.equal(managerEnv('npm', '/tmp/lpm-bench-self-test').npm_config_globalconfig,
    path.join(homeDir('/tmp/lpm-bench-self-test'), '.npm-globalrc'), 'the host\u2019s global npmrc stays out of the run');

  // Engine-strict relaxation reaches only the managers that read each setting.
  assert.ok(installCommand('pnpm', '/tmp/lpm-bench-self-test', false, { noEngineStrict: true })
    .includes('--config.engine-strict=false'));
  assert.equal(installCommand('pnpm', '/tmp/lpm-bench-self-test', false, { noEngineStrict: false })
    .includes('--config.engine-strict=false'), false);
  assert.equal(managerEnv('npm', '/tmp/lpm-bench-self-test', false, undefined, null, true).npm_config_engine_strict, 'false');
  assert.equal(managerEnv('npm', '/tmp/lpm-bench-self-test', false, undefined, null, false).npm_config_engine_strict, undefined);
  for (const other of ['lpm', 'bun', 'pnpm', 'yarn']) {
    const env = managerEnv(other, '/tmp/lpm-bench-self-test', false, undefined, null, true);
    assert.equal(env.npm_config_engine_strict, undefined, other);
    assert.equal(env.pnpm_config_engine_strict, undefined, other);
  }
  assert.equal(managerEnv('bun', '/tmp/lpm-bench-self-test').PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS, undefined);

  const sevenDays = parseMinReleaseAge('7d');
  const lpmMraCmd = installCommand('lpm', '/tmp/lpm-bench-self-test', false, {
    releaseAge: sevenDays,
    noEngineStrict: true,
  });
  assert.ok(lpmMraCmd.includes('--policy=deny'));
  assert.ok(lpmMraCmd.includes('--no-engine-strict'));
  assert.ok(lpmMraCmd.includes('--min-release-age=7d'));
  assert.deepEqual(installCommand('bun', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }), [
    'bun',
    'install',
    '--ignore-scripts',
    '--minimum-release-age=604800',
  ]);
  assert.ok(
    installCommand('pnpm', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }).includes(
      '--config.minimum-release-age=10080',
    ),
  );
  assert.deepEqual(
    installCommand('npm', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }).slice(-2),
    ['--min-release-age', '7'],
  );
  assert.deepEqual(
    installCommand('upm', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }).slice(-2),
    ['--min-release-age', '7'],
  );
  assert.deepEqual(
    installCommand('nub', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }).slice(-2),
    ['--minimum-release-age', '10080'],
  );
  assert.ok(
    installCommand('deno', '/tmp/lpm-bench-self-test', false, { releaseAge: sevenDays }).includes(
      '--minimum-dependency-age=10080',
    ),
  );
  assert.equal(
    managerEnv('yarn', '/tmp/lpm-bench-self-test', false, undefined, sevenDays).YARN_NPM_MINIMAL_AGE_GATE,
    '10080',
  );
  assert.equal(
    managerEnv('pnpm', '/tmp/lpm-bench-self-test').PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS,
    'false',
  );
  // Recursive workspace firewall aggregation.
  assert.equal(
    verifyFirewall(
      {
        recursive: true,
        targets: [
          { security: { firewall: { ...healthyFirewall, checked_count: 3, allow_count: 2, warn_count: 1, block_count: 0, unknown_count: 1 } } },
          { security: { firewall: { ...healthyFirewall, checked_count: 2, allow_count: 2, warn_count: 0, block_count: 0, unknown_count: 0 } } },
        ],
      },
      'lpm',
      'monitor',
    ).ok,
    true,
  );
  assert.equal(
    verifyFirewall(
      {
        recursive: true,
        targets: [
          { security: { firewall: healthyFirewall } },
          { security: { firewall: { ...healthyFirewall, rpc_failed: true } } },
        ],
      },
      'lpm',
      'monitor',
    ).ok,
    false,
  );
  assert.equal(
    verifyFirewall(
      { recursive: true, targets: [{ up_to_date: true }, { no_dependencies: true }] },
      'lpm',
      'monitor',
      true,
    ).ok,
    true,
  );

  // Cache clocks by each manager's own rules: the stale row moves them back by
  // the age, the expired row puts them past expiry.
  const expiryRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-six-state-expiry-test-'));
  try {
    const nowSecs = Math.floor(Date.now() / 1000);
    const near = (actual, expected, label) => assert.ok(Math.abs(actual - expected) <= 5, `${label}: ${actual} vs ${expected}`);
    const mtimeOf = (file) => fs.statSync(file).mtimeMs / 1000;
    const setMtime = (file, secs) => fs.utimesSync(file, secs, secs);
    const writeFile = (file, contents, options) => {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, contents, options);
    };

    // Bun: the expiry inside each manifest.
    const bunCache = dependencyCacheDir('bun', expiryRoot);
    // The first bytes of a manifest Bun 1.4.5 wrote (cache format v0.0.8) at
    // REAL_BUN_MANIFEST_WRITTEN_AT, with the registry's 300 s max-age.
    const REAL_BUN_MANIFEST_HEAD = '23212f7573722f62696e2f656e762062756e0a62756e2d6e706d2d6d616e69666573742d63616368652d76302e302e380acd5fff1e1f4d1e9c1a00000000000000000000000000006f0300001d0000808c03000024000080b003000018000080cb05156b00000000';
    const REAL_BUN_MANIFEST_WRITTEN_AT = 1_796_539_551;
    const v008 = BUN_MANIFEST_FORMATS.get('0.0.8');
    const v008Offset = v008.expiryOffset;
    const realManifest = Buffer.concat([Buffer.from(REAL_BUN_MANIFEST_HEAD, 'hex'), Buffer.alloc(v008.minBytes)]);
    assert.equal(realManifest.readUInt32LE(v008Offset), REAL_BUN_MANIFEST_WRITTEN_AT + 300,
      'the v0.0.8 expiry offset must hold the expiry of a real manifest');
    const bunManifest = path.join(bunCache, 'react.npm');
    const writeBunManifest = (expirySecs) => {
      realManifest.writeUInt32LE(expirySecs, v008Offset);
      writeFile(bunManifest, realManifest);
    };
    const bunExpiry = () => fs.readFileSync(bunManifest).readUInt32LE(v008Offset);
    assert.throws(() => ageDependencyCache('bun', expiryRoot, 7200),
      (error) => error instanceof PreparationError && /bun stale-cache-warm found no registry metadata/.test(error.message),
      'a stale row with nothing to age must block the cell rather than measure a cold cache');
    writeBunManifest(nowSecs + 300);
    setMtime(bunManifest, nowSecs - 50);
    writeFile(path.join(bunCache, 'not-a-manifest.npm'), 'other');
    writeFile(path.join(bunCache, 'cut-off.npm'), `${BUN_MANIFEST_HEADER_PREFIX}0.0`);
    writeFile(path.join(bunCache, 'short.npm'), realManifest.subarray(0, v008Offset + 4));
    assert.deepEqual(expireDependencyMetadata('bun', expiryRoot, 7200), { metadata_entries_aged: 1, metadata_entries_skipped: 3 },
      'another header, a file cut off inside the format line and one cut off after the expiry are all skipped');
    near(bunExpiry(), nowSecs - 7200, 'bun expired');
    near(mtimeOf(bunManifest), nowSecs - 50, 'the expired row moves only the clock inside the file');
    writeBunManifest(nowSecs + 300);
    setMtime(bunManifest, nowSecs - 50);
    const bunStale = ageDependencyCache('bun', expiryRoot, 7200);
    assert.equal(bunStale.metadata_entries_aged, 1);
    assert.equal(bunStale.cache_aged_files, 4, 'every file in the cache moves back too');
    near(bunExpiry(), nowSecs + 300 - 7200, 'bun stale');
    near(mtimeOf(bunManifest), nowSecs - 50 - 7200, 'the rewritten manifest keeps its own time, moved back');
    writeBunManifest(nowSecs + 300);
    ageDependencyCache('bun', expiryRoot, 60);
    near(bunExpiry(), nowSecs + 240, 'a manifest a minute old is still fresh for Bun');
    const otherFormat = Buffer.from(realManifest);
    otherFormat.write('9.9.9', BUN_MANIFEST_HEADER_PREFIX.length, 'latin1');
    otherFormat.writeUInt32LE(nowSecs + 300, v008Offset);
    writeFile(path.join(bunCache, 'future.npm'), otherFormat);
    assert.throws(() => expireDependencyMetadata('bun', expiryRoot, 7200), /format v9\.9\.9/,
      'a format the harness has no offset for must stop preparation even with a plausible value at the old offset');
    fs.rmSync(path.join(bunCache, 'future.npm'));
    const movedField = Buffer.from(realManifest);
    movedField.writeUInt32LE(7, v008Offset);
    writeFile(path.join(bunCache, 'odd.npm'), movedField);
    assert.throws(() => expireDependencyMetadata('bun', expiryRoot, 7200), /layout has changed/);
    fs.rmSync(bunCache, { recursive: true });
    writeFile(path.join(bunCache, 'renamed-header.npm'), 'bun-npm-manifest-cache-v2\n');
    assert.throws(() => expireDependencyMetadata('bun', expiryRoot, 7200),
      (error) => error instanceof PreparationError && /1 in a format/.test(error.message),
      'expiring nothing must block the cell rather than measure a warm cache');

    // pnpm: the mtime of each metadata mirror.
    const pnpmCache = path.join(homeDir(expiryRoot), '.cache', 'pnpm');
    const pnpmMirrorDirs = ['v12/metadata', 'v12/metadata-pnpr', 'v12/metadata-full', 'v12/metadata-full-filtered',
      'v12/metadata-private/descriptor/metadata'];
    const pnpmMirrors = pnpmMirrorDirs.map((dir) => path.join(pnpmCache, ...dir.split('/'), 'registry', 'react.jsonl'));
    const pnpmOthers = ['v12/files/metadata.json', 'v12/metadata-pnpr-records/react.jsonl', 'lockfile-verified.jsonl',
      'v12/metadata/registry/react.jsonl.4242.7.tmp', 'metadata-v1.3/registry/react.json']
      .map((file) => path.join(pnpmCache, ...file.split('/')));
    const pnpmOtherFormat = path.join(pnpmCache, 'v12', 'metadata', 'registry', 'vue.jsonl');
    for (const file of pnpmMirrors) writeFile(file, `${PNPM_MIRROR_FORMAT_ID}2 2\n{}{}`);
    for (const file of pnpmOthers) writeFile(file, `${PNPM_MIRROR_FORMAT_ID}2 2\n{}{}`);
    writeFile(pnpmOtherFormat, 'pnpm-meta-v2 2 2\n{}{}');
    assert.deepEqual(expireDependencyMetadata('pnpm', expiryRoot, 7200),
      { metadata_entries_aged: pnpmMirrors.length, metadata_entries_skipped: 1 },
      'temporary files, release records and older layouts are not mirrors; another format is skipped');
    for (const mirror of pnpmMirrors) {
      assert.equal(mtimeOf(mirror), PNPM_EXPIRED_MIRROR_SECS, `${mirror} is dated before any release-age cutoff`);
    }
    for (const other of [...pnpmOthers, pnpmOtherFormat]) near(mtimeOf(other), nowSecs, `${other} keeps its time`);
    for (const file of [...pnpmMirrors, ...pnpmOthers]) fs.utimesSync(file, nowSecs - 30, nowSecs - 100);
    const pnpmStale = ageDependencyCache('pnpm', expiryRoot, 7200);
    assert.equal(pnpmStale.metadata_entries_aged, pnpmMirrors.length);
    for (const file of [...pnpmMirrors, ...pnpmOthers]) near(mtimeOf(file), nowSecs - 7300, `${file} moves back once`);
    near(fs.statSync(pnpmMirrors[0]).atimeMs / 1000, nowSecs - 7230, 'a mirror keeps its own access time, moved back');
    // A `metadata` directory above pnpm's cache must not make every file a mirror.
    const nestedRoot = path.join(expiryRoot, 'metadata', 'run');
    const nestedOther = path.join(homeDir(nestedRoot), '.cache', 'pnpm', 'v12', 'files', 'x');
    const nestedMirror = path.join(homeDir(nestedRoot), '.cache', 'pnpm', 'v12', 'metadata', 'x.jsonl');
    for (const file of [nestedOther, nestedMirror]) writeFile(file, `${PNPM_MIRROR_FORMAT_ID}2 2\n{}{}`);
    assert.equal(expireDependencyMetadata('pnpm', nestedRoot, 7200).metadata_entries_aged, 1);
    near(mtimeOf(nestedOther), nowSecs, 'files outside the mirrors keep their times');
    const recordsRoot = path.join(expiryRoot, 'records-only');
    writeFile(path.join(homeDir(recordsRoot), '.cache', 'pnpm', 'v12', 'metadata-pnpr-records', 'react.jsonl'),
      `${PNPM_MIRROR_FORMAT_ID}2 2\n{}{}`);
    writeFile(path.join(homeDir(recordsRoot), '.cache', 'pnpm', 'v12', 'metadata', 'registry', 'react.jsonl.1.1.tmp'),
      `${PNPM_MIRROR_FORMAT_ID}2 2\n{}{}`);
    assert.throws(() => expireDependencyMetadata('pnpm', recordsRoot, 7200), PreparationError,
      'release records and leftover temporary files alone must not pass for expired metadata');

    // LPM: the mtime of each metadata file is its expiry instant.
    const lpmCacheDir = path.join(lpmHomeDir(expiryRoot), 'cache');
    const lpmMetadata = path.join(lpmCacheDir, 'metadata', '0123456789abcdef');
    const lpmFutureFormat = path.join(lpmCacheDir, 'metadata', 'fedcba9876543210');
    const lpmNodeVersions = path.join(lpmCacheDir, 'metadata', 'node-versions', 'index.json');
    const lpmStoreFile = path.join(lpmHomeDir(expiryRoot), 'store', 'v2', 'react', 'package.json');
    const writeLpmMetadata = (expirySecs, validatedSecs = expirySecs - 300) => {
      const validated = String(Math.floor(validatedSecs)).padStart(10, '0');
      writeFile(lpmMetadata, `LPM-MD-V9\n300 ${validated}\n\n${'0'.repeat(32)}\n\u0081`);
      setMtime(lpmMetadata, expirySecs);
    };
    const lpmValidationTime = () => Number(/^LPM-MD-V9\n\d+ (\d{10})\n/.exec(fs.readFileSync(lpmMetadata, 'latin1'))[1]);
    const lpmLinkSidecar = path.join(lpmHomeDir(expiryRoot), 'store', 'v2', 'links', 'react-key', LPM_LINK_META_FILENAME);
    writeFile(lpmNodeVersions, '{}');
    writeFile(lpmStoreFile, '{}');
    writeFile(lpmLinkSidecar, '{}');
    assert.throws(() => expireDependencyMetadata('lpm', expiryRoot, 7200), PreparationError,
      'records that are not registry metadata must not pass for expired metadata');
    writeFile(path.join(lpmCacheDir, 'metadata', 'header-only'), 'LPM-MD-V9\n');
    writeFile(path.join(lpmCacheDir, 'metadata', 'no-payload'), `LPM-MD-V9\n300\n\n${'0'.repeat(32)}\n`);
    assert.throws(() => expireDependencyMetadata('lpm', expiryRoot, 7200), /2 in a format/,
      'a metadata header without the rest of the entry must not pass for expired metadata');
    writeLpmMetadata(nowSecs + 300);
    writeFile(lpmFutureFormat, 'LPM-MD-V10\nwhatever');
    assert.deepEqual(expireDependencyMetadata('lpm', expiryRoot, 7200),
      { metadata_entries_aged: 1, metadata_entries_skipped: 3, verdict_entries_aged: 0 });
    near(mtimeOf(lpmMetadata), nowSecs - 7200, 'lpm expired');
    near(lpmValidationTime(), nowSecs - 7200 - 300, 'the recorded validation time moves with the expiry');
    near(mtimeOf(lpmNodeVersions), nowSecs, 'other LPM records keep their times');
    near(mtimeOf(lpmLinkSidecar), nowSecs, 'the expired row leaves the store alone');
    writeLpmMetadata(nowSecs + 300);
    expireDependencyMetadata('lpm-monitor', expiryRoot, 7200, parseMinReleaseAge('7d'));
    near(mtimeOf(lpmMetadata), nowSecs - 7200 - 86_400, 'under a release age, the safety margin is at most a day');
    near(lpmValidationTime(), nowSecs - 7200 - 86_400 - 300, 'so does the validation the release-age window reads');
    writeLpmMetadata(nowSecs + 300);
    expireDependencyMetadata('lpm', expiryRoot, 7200, parseMinReleaseAge('2h'));
    near(mtimeOf(lpmMetadata), nowSecs - 7200 - 7200, 'a cooldown shorter than a day ends the margin first');
    writeLpmMetadata(nowSecs + 300);
    fs.utimesSync(lpmMetadata, nowSecs - 30, nowSecs + 300);
    const lpmStale = ageDependencyCache('lpm', expiryRoot, 7200);
    assert.equal(lpmStale.metadata_entries_aged, 1);
    near(mtimeOf(lpmMetadata), nowSecs + 300 - 7200, 'the stale row moves the expiry back once, not twice');
    near(fs.statSync(lpmMetadata).atimeMs / 1000, nowSecs - 30 - 7200, 'and keeps the access time apart from it');
    near(lpmValidationTime(), nowSecs - 7200, 'and moves the validation time with the expiry');
    near(mtimeOf(lpmNodeVersions), nowSecs - 7200, 'the rest of the cache moves back too');
    near(mtimeOf(lpmStoreFile), nowSecs, 'the package store keeps its times');
    near(mtimeOf(lpmLinkSidecar), nowSecs - 7200, 'a store link\u2019s use time moves back, so LPM re-dates it');
    writeLpmMetadata(nowSecs + 300);
    ageDependencyCache('lpm', expiryRoot, 60);
    near(mtimeOf(lpmMetadata), nowSecs + 240, 'metadata a minute old is still fresh for LPM');
    writeLpmMetadata(nowSecs + 300, 0);
    expireDependencyMetadata('lpm', expiryRoot, 7200);
    assert.equal(lpmValidationTime(), 0, 'an entry that forbids stale answers keeps forbidding them');
    writeFile(lpmMetadata, `LPM-MD-V9\n300\n\n${'0'.repeat(32)}\n\u0081`);
    setMtime(lpmMetadata, nowSecs + 300);
    expireDependencyMetadata('lpm', expiryRoot, 7200);
    near(mtimeOf(lpmMetadata), nowSecs - 7200, 'an entry written before validation times were recorded still ages');

    // LPM monitor verdicts carry their own expiry.
    const verdictFile = path.join(lpmCacheDir, 'metadata', 'firewall-verdicts', 'abc.json');
    const writeVerdicts = () => writeFile(verdictFile, JSON.stringify({ version: LPM_VERDICT_CACHE_VERSION, entries: {
      'react@19.0.0': { expires_at: nowSecs + 300, unknown: false, matched: false },
      'next@16.0.0': { expires_at: nowSecs + 120, unknown: true, matched: false },
    } }), { mode: 0o600 });
    const verdictExpiries = () => Object.values(JSON.parse(fs.readFileSync(verdictFile, 'utf8')).entries).map((entry) => entry.expires_at);
    writeVerdicts();
    setMtime(verdictFile, nowSecs - 50);
    writeLpmMetadata(nowSecs + 300);
    assert.equal(ageDependencyCache('lpm-monitor', expiryRoot, 7200).verdict_entries_aged, 2);
    assert.deepEqual(verdictExpiries(), [nowSecs + 300 - 7200, nowSecs + 120 - 7200]);
    near(mtimeOf(verdictFile), nowSecs - 50 - 7200, 'the verdict file keeps its own time, moved back');
    assert.equal(JSON.parse(fs.readFileSync(verdictFile, 'utf8')).entries['next@16.0.0'].unknown, true,
      'verdicts keep their other fields');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(verdictFile).mode & 0o777, 0o600, 'LPM only trusts an owner-only verdict file');
    }
    writeVerdicts();
    writeLpmMetadata(nowSecs + 300);
    ageDependencyCache('lpm-monitor', expiryRoot, 60);
    assert.deepEqual(verdictExpiries(), [nowSecs + 240, nowSecs + 60], 'verdicts a minute old are still fresh');
    writeVerdicts();
    setMtime(verdictFile, nowSecs - 50);
    writeLpmMetadata(nowSecs + 300);
    assert.equal(expireDependencyMetadata('lpm-monitor', expiryRoot, 60).verdict_entries_aged, 2);
    near(mtimeOf(verdictFile), nowSecs - 50, 'the expired row moves only the expiries inside the file');
    assert.ok(verdictExpiries().every((expiry) => expiry <= Math.floor(Date.now() / 1000) - 60),
      `the expired row puts every verdict past expiry, even with a short age: ${verdictExpiries()}`);
    assert.equal(moveLpmVerdictClocks('bun', expiryRoot, { ageSecs: 7200, expire: true }), null);
    writeFile(verdictFile, JSON.stringify({ version: 99, entries: {} }));
    assert.throws(() => expireDependencyMetadata('lpm', expiryRoot, 7200), PreparationError);
    fs.rmSync(lpmCacheDir, { recursive: true });
    assert.throws(() => expireDependencyMetadata('lpm', expiryRoot, 7200), PreparationError);

    // npm: `metadata.time` in each cacache index entry, against the response's freshness lifetime.
    const npmCacheDir = dependencyCacheDir('npm', expiryRoot);
    const npmBucket = path.join(npmCacheDir, 'index-v5', '98', '20', 'bucket');
    const npmContent = (body, store = true) => {
      const digest = crypto.createHash('sha512').update(body).digest();
      const hex = digest.toString('hex');
      if (store) writeFile(path.join(npmCacheDir, 'content-v2', 'sha512', hex.slice(0, 2), hex.slice(2, 4), hex.slice(4)), body);
      return `sha512-${digest.toString('base64')}`;
    };
    const npmEntry = (url, resHeaders, timeMs, { body = url, stored = true } = {}) => ({
      key: `make-fetch-happen:request-cache:${url}`, integrity: npmContent(body, stored), time: timeMs + 3, size: 10,
      metadata: { time: timeMs, url, reqHeaders: {}, resHeaders: { date: new Date(timeMs).toUTCString(), etag: 'W/"1"',
        'last-modified': 'Fri, 26 May 2023 16:12:34 GMT', ...resHeaders }, options: { compress: true } },
    });
    const indexLine = (entry) => {
      const json = JSON.stringify(entry);
      return `\n${sha1(json)}\t${json}`;
    };
    const nowMs = nowSecs * 1000;
    const json = { 'content-type': 'application/json' };
    const tarball = { 'content-type': 'application/octet-stream', 'cache-control': 'public, immutable, max-age=31557600' };
    const tarballLine = indexLine(npmEntry('https://registry.npmjs.org/react/-/react-19.0.0.tgz', tarball, nowMs));
    // A direct URL dependency has no `/-/` segment; it is a tarball all the same.
    const urlTarballLine = indexLine(npmEntry('https://cdn.example/react.tgz', tarball, nowMs));
    const corruptLine = `\n${'0'.repeat(40)}\t${JSON.stringify(npmEntry('https://registry.npmjs.org/vue', json, nowMs))}`;
    const removedLine = indexLine({ key: 'make-fetch-happen:request-cache:https://registry.npmjs.org/old', integrity: null,
      time: nowMs, size: 0, metadata: null });
    // audit's advisory cache: derived data with no freshness clock.
    const advisoryLine = indexLine({ key: 'security-advisory:next-auth:abc', integrity: 'sha512-y', time: nowMs, size: 9 });
    // An entry from a make-fetch-happen that wrote no `metadata.time` is dated by the entry's own time.
    const legacyEntry = npmEntry('https://registry.npmjs.org/@scope%2fvue', { ...json, 'cache-control': 'max-age=300' },
      nowMs - 1003);
    delete legacyEntry.metadata.time;
    const packumentEntries = {
      maxAge: npmEntry('https://registry.npmjs.org/react', { ...json, 'cache-control': 'public, max-age=300' }, nowMs),
      quoted: npmEntry('https://registry.npmjs.org/next', { ...json, 'cache-control': 'max-age="600"' }, nowMs),
      expires: npmEntry('https://registry.npmjs.org/zod', { ...json, expires: new Date(nowMs + 300_000).toUTCString() }, nowMs),
      heuristic: npmEntry('https://registry.npmjs.org/ms', { ...json, 'last-modified': new Date(nowMs - 10_000_000).toUTCString() },
        nowMs),
      // Behind a registry whose path happens to contain `/-/`.
      prefixed: npmEntry('https://mirror.example/-/npm/@scope%2fpkg', { ...json, 'cache-control': 'max-age=300' }, nowMs),
      // Written by a clock running ahead: the expired row still puts it in the past.
      future: npmEntry('https://registry.npmjs.org/ahead', { ...json, 'cache-control': 'max-age=300' }, nowMs + 3_600_000),
      // Index entry whose content is gone: cacache reads it as a miss.
      missing: npmEntry('https://registry.npmjs.org/gone', { ...json, 'cache-control': 'max-age=300' }, nowMs, { stored: false }),
    };
    const writeNpmIndex = () => writeFile(npmBucket, Object.values(packumentEntries).map(indexLine).join('') + tarballLine
      + urlTarballLine + corruptLine + removedLine + advisoryLine + indexLine(legacyEntry));
    const npmEntries = () => fs.readFileSync(npmBucket, 'utf8').split('\n').filter(Boolean).map((line) => {
      const [hash, body] = line.split('\t');
      return { line: `\n${line}`, valid: sha1(body) === hash, entry: JSON.parse(body) };
    });
    const npmByUrl = () => new Map(npmEntries().map((item) => [item.entry.metadata?.url ?? item.entry.key, item]));
    writeNpmIndex();
    setMtime(npmBucket, nowSecs - 50);
    assert.deepEqual(expireDependencyMetadata('npm', expiryRoot, 7200), { metadata_entries_aged: 7, metadata_entries_skipped: 1 },
      'every packument with content counts; tarballs, a missing body and advisories do not; the corrupt line is unrecognized');
    near(mtimeOf(npmBucket), nowSecs - 50, 'the expired row moves only the times inside the index');
    const expired = npmByUrl();
    const pastLifetime = (lifetimeSecs) => nowMs - (lifetimeSecs + 7200) * 1000;
    for (const [name, lifetime] of [['react', 300], ['next', 600], ['zod', 300], ['ms', 1000]]) {
      const { valid, entry } = expired.get(`https://registry.npmjs.org/${name}`);
      assert.equal(valid, true, 'a rewritten entry carries the hash cacache checks');
      assert.equal(entry.metadata.time, pastLifetime(lifetime), `${name} goes past its ${lifetime} s lifetime by the age`);
    }
    const zod = expired.get('https://registry.npmjs.org/zod').entry.metadata.resHeaders;
    assert.equal(Date.parse(zod.expires) - Date.parse(zod.date), 300_000, 'Expires moves with Date, keeping the lifetime');
    assert.equal(expired.get('https://registry.npmjs.org/ms').entry.metadata.resHeaders['last-modified'],
      new Date(nowMs - 10_000_000).toUTCString(), 'Last-Modified stays, since npm sends it back to revalidate');
    assert.equal(expired.get('https://mirror.example/-/npm/@scope%2fpkg').entry.metadata.time, pastLifetime(300));
    near(expired.get('https://registry.npmjs.org/ahead').entry.metadata.time / 1000, pastLifetime(300) / 1000,
      'a response dated ahead of now expires from now');
    assert.equal(expired.get('https://registry.npmjs.org/@scope%2fvue').entry.time, nowMs - 1000 - (300 + 7200) * 1000,
      'a legacy entry expires by its own time');
    for (const line of [tarballLine, urlTarballLine, corruptLine, removedLine, advisoryLine]) {
      assert.ok(npmEntries().some((item) => item.line === line), 'tarballs, ignored lines, removals and advisories stay as they were');
    }
    writeNpmIndex();
    setMtime(npmBucket, nowSecs - 50);
    const npmStale = ageDependencyCache('npm', expiryRoot, 7200);
    assert.equal(npmStale.metadata_entries_aged, 7);
    near(mtimeOf(npmBucket), nowSecs - 50 - 7200, 'the rewritten bucket keeps its own time, moved back');
    const stale = npmByUrl();
    assert.equal(stale.get('https://registry.npmjs.org/react').entry.metadata.time, nowMs - 7_200_000);
    assert.equal(stale.get('https://cdn.example/react.tgz').entry.metadata.time, nowMs - 7_200_000,
      'the stale row moves every response back, tarballs too');
    const staleZod = stale.get('https://registry.npmjs.org/zod').entry.metadata.resHeaders;
    assert.equal(Date.parse(staleZod.expires) - Date.parse(staleZod.date), 300_000,
      'a two-hour-old response keeps its five-minute lifetime, so npm sees it as expired');
    assert.equal(stale.get('security-advisory:next-auth:abc').entry.time, nowMs, 'advisories keep their time');
    writeFile(npmBucket, tarballLine + urlTarballLine);
    assert.throws(() => expireDependencyMetadata('npm', expiryRoot, 7200), PreparationError,
      'tarballs alone must not pass for expired metadata');
    assert.equal(npmFreshnessLifetimeSecs({ 'cache-control': 'no-cache, max-age=300' }, nowMs), 0);
    assert.equal(npmFreshnessLifetimeSecs({ 'cache-control': 'max-age=60, stale-while-revalidate=30' }, nowMs), 90);
    assert.equal(npmFreshnessLifetimeSecs({ expires: '0', date: new Date(nowMs).toUTCString() }, nowMs), 0);
    assert.equal(npmFreshnessLifetimeSecs({ 'cache-control': 'immutable' }, nowMs), 86_400);

    const fileError = Object.assign(new Error("EPERM: operation not permitted, utime 'x'"), { code: 'EPERM' });
    assert.throws(() => blockOnFileError('bun', 'stale-cache-warm', () => { throw fileError; }),
      (error) => error instanceof PreparationError && /bun stale-cache-warm couldn't move its cache clocks: EPERM/.test(error.message),
      'a file the harness can\u2019t retime blocks the cell instead of ending the run');
    assert.throws(() => blockOnFileError('bun', 'stale-cache-warm', () => { throw new TypeError('bug'); }),
      (error) => error instanceof TypeError, 'a harness bug still ends the run');
    assert.deepEqual(blockOnFileError('bun', 'stale-cache-warm', () => ({ ok: true })), { ok: true });

    for (const scenario of CACHE_AGE_SCENARIOS) {
      for (const manager of ['lpm', 'lpm-monitor', 'bun', 'pnpm', 'npm']) {
        assert.equal(scenarioUnsupportedReason(manager, scenario), null, `${manager} ${scenario}`);
      }
      for (const manager of ['aube', 'nub', 'deno', 'vlt', 'upm', 'yarn']) {
        assert.match(scenarioUnsupportedReason(manager, scenario), /doesn't model the clocks/, `${manager} ${scenario}`);
      }
    }
    assert.equal(scenarioUnsupportedReason('aube', 'ci-warm-cache'), null);
    assert.throws(() => ageDependencyCache('yarn', expiryRoot, 7200), /doesn't model the clocks yarn uses/);
  } finally {
    fs.rmSync(expiryRoot, { recursive: true, force: true });
  }

  // Unsupported cells are reported as such, and don't fail the run.
  const unsupported = unsupportedRow({ sample: 1, scenario: 'expired-metadata-warm', manager: 'aube' }, 'no clock');
  assert.equal(countsAsFailure(unsupported), false);
  assert.equal(countsAsFailure({ ok: false, phase: 'preparation', verification: { ok: false } }), true);
  assert.equal(countsAsFailure({ ok: true, verification: { ok: false } }), true);
  const [expiredSummary] = summarize([unsupported], ['lpm', 'aube'], [SCENARIOS_BY_ID.get('expired-metadata-warm')]);
  assert.equal(expiredSummary.managers.aube.unsupported_samples, 1);
  assert.equal(expiredSummary.managers.aube.successful_samples, 0);
  assert.equal(expiredSummary.managers.lpm.unsupported_samples, 0);
  const unsupportedMarkdown = renderMarkdown({
    samples: 1, managers: ['lpm', 'aube'], manager_info: { lpm: { version: 'test' }, aube: { version: 'test' } },
    fixture: {}, manager_order: MANAGER_ORDER_SCHEME, order_seed: 'seed',
  }, [{ title: 'Expired metadata', state: 's', managers: {
    lpm: { successful_samples: 1, unsupported_samples: 0 },
    aube: { successful_samples: 0, unsupported_samples: 1 },
  }, lpm_ratios: { lpm: {}, aube: {} } }], []);
  assert.match(unsupportedMarkdown, /\| aube \| unsupported \|/);
  assert.match(unsupportedMarkdown, /\| lpm \| 1\/1 \|/);

  // The load guard waits for a busy machine to settle, within a deadline.
  const fakeClock = (loads) => {
    let time = 0;
    let index = 0;
    return {
      readLoad1: () => loads[Math.min(index++, loads.length - 1)],
      sleep: (ms) => { time += ms; },
      now: () => time,
      cpuCount: 18,
      log: () => {},
    };
  };
  assert.equal(defaultMaxLoad(18), 2.7);
  assert.equal(defaultMaxLoad(4), 1);
  assert.deepEqual(awaitQuietMachine({}, { ...fakeClock([0.5]), platform: 'darwin' }),
    { max_load: 2.7, load_wait_secs: 180, allow_loaded: false, status: 'quiet', load1: 0.5, waited_ms: 0 });
  const settled = awaitQuietMachine({}, { ...fakeClock([4, 3.5, 3, 2.5]), platform: 'linux' });
  assert.equal(settled.status, 'settled');
  assert.equal(settled.waited_ms, 3 * LOAD_POLL_MS);
  assert.throws(() => awaitQuietMachine({ loadWaitSecs: '20' }, { ...fakeClock([4]), platform: 'linux' }),
    /machine is busy .* after 20s/);
  assert.equal(awaitQuietMachine({ allowLoaded: true }, { ...fakeClock([9]), platform: 'linux' }).status, 'allowed');
  assert.equal(awaitQuietMachine({ maxLoad: '10' }, { ...fakeClock([9]), platform: 'linux' }).status, 'quiet');
  const windows = awaitQuietMachine({}, { ...fakeClock([0]), platform: 'win32' });
  assert.equal(windows.status, 'unavailable');
  assert.equal(windows.load1, null);
  assert.equal(currentLoadAverage('win32'), null);
  for (const maxLoad of ['0', 'abc', '-1']) {
    assert.throws(() => awaitQuietMachine({ maxLoad, allowLoaded: true }, { ...fakeClock([0]), platform: 'linux' }),
      /--max-load must be a positive number/, maxLoad);
  }
  assert.deepEqual(parseArgs(['--load-wait-secs', '30', '--settle-ms', '0']), { loadWaitSecs: '30', settleMs: '0' });
  // A wait shorter than the poll interval still ends at its deadline.
  const shortWait = fakeClock([4, 4, 4]);
  const sleeps = [];
  const sleepAndRecord = shortWait.sleep;
  shortWait.sleep = (ms) => { sleeps.push(ms); sleepAndRecord(ms); };
  assert.throws(() => awaitQuietMachine({ loadWaitSecs: '1' }, { ...shortWait, platform: 'linux' }), /after 1s/);
  assert.deepEqual(sleeps, [1000], 'no sleep runs past the deadline');
  assert.deepEqual(awaitQuietMachine({ loadWaitSecs: '1' }, { ...fakeClock([4, 2]), platform: 'linux' }),
    { max_load: 2.7, load_wait_secs: 1, allow_loaded: false, status: 'settled', load1: 2, waited_ms: 1000 });

  // A failed filesystem sync blocks the sample rather than measuring unflushed writeback.
  assert.equal(syncFilesystem('none', () => assert.fail('Windows has no sync to run')), null);
  assert.equal(syncFilesystem('sync', () => ({ status: 0, stderr: '' })), null);
  assert.match(syncFilesystem('sync', () => ({ error: new Error('spawnSync sync ETIMEDOUT') })), /ETIMEDOUT/);
  assert.match(syncFilesystem('sync', () => ({ status: 1, stderr: 'sync: I/O error\n' })), /exited with 1: sync: I\/O error/);
  assert.match(syncFilesystem('sync', () => ({ status: null, signal: 'SIGKILL', stderr: '' })), /exited with SIGKILL/);

  // Workspace firewall reports keep the cache and join fields.
  const workspaceFirewall = extractFirewallReport({
    recursive: true,
    targets: [
      { security: { firewall: { ...healthyFirewall, lookup_mode: 'batch', matched_count: 1, bypassed_count: 0,
        unattributed_block_count: 0, cache_hit_count: 3, join_wait_ms: 40 } } },
      { security: { firewall: { ...healthyFirewall, lookup_mode: 'batch', matched_count: 2, bypassed_count: 1,
        unattributed_block_count: 0, cache_hit_count: 2, join_wait_ms: 90 } } },
      { up_to_date: true },
    ],
  });
  assert.equal(workspaceFirewall.cache_hit_count, 5);
  assert.equal(workspaceFirewall.join_wait_ms, 90);
  assert.equal(workspaceFirewall.lookup_mode, 'batch');
  assert.equal(workspaceFirewall.matched_count, 3);
  assert.equal(workspaceFirewall.bypassed_count, 1);
  assert.equal(workspaceFirewall.unattributed_block_count, 0);
  assert.equal(workspaceFirewall.missing_target_reports, 0);
  assert.equal(verifyFirewall({ recursive: true, targets: [{ security: { firewall: healthyFirewall } }] },
    'lpm', 'monitor').ok, true);
  const missingTarget = { recursive: true, targets: [{ security: { firewall: healthyFirewall } }, { count: 3 }] };
  assert.equal(extractFirewallReport(missingTarget).missing_target_reports, 1);
  assert.match(verifyFirewall(missingTarget, 'lpm', 'monitor').error, /without a firewall report/);
  assert.equal(verifyFirewall({ recursive: true, targets: [{ count: 3 }] }, 'lpm', 'monitor', true).ok, false,
    'a workspace whose only installing target has no report is not up to date');
  const mixedModes = { recursive: true, targets: [{ security: { firewall: healthyFirewall } },
    { security: { firewall: { ...healthyFirewall, mode: 'enforce' } } }] };
  assert.equal(extractFirewallReport(mixedModes).mode, 'mixed');
  assert.equal(verifyFirewall(mixedModes, 'lpm', 'monitor').ok, false);
  const missingField = { recursive: true, targets: [{ security: { firewall: healthyFirewall } },
    { security: { firewall: { ...healthyFirewall, checked_count: undefined } } }] };
  assert.equal(extractFirewallReport(missingField).checked_count, undefined);
  assert.equal(verifyFirewall(missingField, 'lpm', 'monitor').ok, false);
  const direct = { ...healthyFirewall, lookup_mode: 'stream' };
  assert.equal(extractFirewallReport({ security: { firewall: direct } }), direct,
    'a single-project report passes through unchanged');
  assert.equal(isUpToDateReport({ recursive: true, targets: [{ up_to_date: true }, { up_to_date: false }] }), false);
  assert.equal(isUpToDateReport({ recursive: true, targets: [] }), false);
  assert.equal(isUpToDateReport({ up_to_date: false }), false);
  const workspaceSummary = summarizeFirewall([
    { firewall: { ...healthyFirewall, cache_hit_count: 4, join_wait_ms: 12 }, firewall_validation: { status: 'validated-verdicts' } },
  ]);
  assert.equal(workspaceSummary.cache_hit_count.median, 4);
  assert.equal(workspaceSummary.join_wait_ms.median, 12);

  // Scenario list parsing.
  assert.equal(parseScenarioList(undefined).length, 6);
  assert.equal(parseScenarioList('default').length, 6);
  assert.equal(parseScenarioList('all').length, 8);
  assert.deepEqual(
    parseScenarioList('first-install,stale-cache-warm,up-to-date').map((item) => item.id),
    ['first-install', 'stale-cache-warm', 'up-to-date'],
  );
  assert.throws(() => parseScenarioList('first-install,first-install'), /duplicates/);
  assert.throws(() => parseScenarioList('bogus'), /unsupported scenario/);

  // Filesystem host-shared VM mount detection.
  for (const shared of ['virtiofs', 'fuse.virtiofs', 'osxfs', '9p', 'vboxsf']) {
    assert.equal(isHostSharedLinuxFilesystem(shared), true, shared);
  }
  for (const nativeFs of ['ext4', 'btrfs', 'xfs', 'tmpfs', 'apfs']) {
    assert.equal(isHostSharedLinuxFilesystem(nativeFs), false, nativeFs);
  }

  // Monorepo staging, script stripping, member cleanup, node_modules entry counting, stale aging, and verification.
  const monoTestRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-six-state-mono-test-'));
  try {
    const srcFixture = path.join(monoTestRoot, 'fixture');
    const stagedRoot = path.join(monoTestRoot, 'run');
    const storeTarget = path.join(monoTestRoot, 'external-store-pkg');
    fs.mkdirSync(path.join(srcFixture, 'apps', 'web'), { recursive: true });
    fs.mkdirSync(path.join(srcFixture, 'node_modules', 'stale-dep'), { recursive: true });
    fs.mkdirSync(path.join(storeTarget, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(storeTarget, 'package.json'), JSON.stringify({ name: 'storybook', version: '8.0.0', main: 'index.js' }));
    fs.writeFileSync(path.join(storeTarget, 'index.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(storeTarget, 'nested', 'extra.js'), 'module.exports = 1;\n');
    fs.writeFileSync(
      path.join(srcFixture, 'package.json'),
      JSON.stringify({
        name: 'mono-root',
        private: true,
        scripts: { build: 'turbo build', postinstall: 'pnpm lint:ws' },
        devDependencies: { storybook: '^8.0.0' },
      }),
    );
    fs.writeFileSync(path.join(srcFixture, 'pnpm-workspace.yaml'), 'packages:\n  - apps/*\n');
    fs.writeFileSync(path.join(srcFixture, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n');
    fs.writeFileSync(
      path.join(srcFixture, 'apps', 'web', 'package.json'),
      JSON.stringify({
        name: '@mono/web',
        version: '0.1.0',
        dependencies: { react: '^19.0.0' },
      }),
    );

    const inspected = inspectFixture(srcFixture, { stripProjectScripts: true });
    assert.deepEqual(inspected.workspace_packages, ['apps/web']);
    assert.deepEqual(inspected.stripped_project_scripts, ['package.json:postinstall']);

    stageFixture(srcFixture, projectDir(stagedRoot), { stripProjectScripts: true });
    assert.equal(fs.existsSync(path.join(projectDir(stagedRoot), 'pnpm-workspace.yaml')), true);
    assert.equal(fs.existsSync(path.join(projectDir(stagedRoot), 'pnpm-lock.yaml')), false);
    assert.equal(fs.existsSync(path.join(projectDir(stagedRoot), 'node_modules')), false);
    const stagedRootPkg = JSON.parse(fs.readFileSync(path.join(projectDir(stagedRoot), 'package.json'), 'utf8'));
    assert.equal(stagedRootPkg.scripts.postinstall, undefined);
    assert.equal(stagedRootPkg.scripts.build, 'turbo build');

    // Simulate V2 symlinked root dep + strict workspace-member dep.
    fs.mkdirSync(path.join(projectDir(stagedRoot), 'node_modules'), { recursive: true });
    fs.symlinkSync(storeTarget, path.join(projectDir(stagedRoot), 'node_modules', 'storybook'));
    const memberReactDir = path.join(projectDir(stagedRoot), 'apps', 'web', 'node_modules', 'react');
    fs.mkdirSync(memberReactDir, { recursive: true });
    fs.writeFileSync(path.join(memberReactDir, 'package.json'), JSON.stringify({ name: 'react', version: '19.1.0', main: 'index.js' }));
    fs.writeFileSync(path.join(memberReactDir, 'index.js'), 'module.exports = {};\n');

    const nmStats = countNodeModulesEntries(projectDir(stagedRoot));
    assert.equal(nmStats.node_modules_roots, 2);
    assert.equal(nmStats.symlinks, 1, 'symlink must be counted once without traversing store target');
    assert.equal(nmStats.directories, 1);
    assert.equal(nmStats.files, 2);
    assert.equal(nmStats.total_entries, 4);

    const verified = verifyInstalledProject(stagedRoot, { explicitVerifyModules: [] });
    assert.equal(verified.ok, true, verified.stderr_tail);
    assert.equal(verified.direct_dependency_count, 2);
    assert.equal(verified.workspace_member_count, 1);
    assert.equal(verified.direct_versions.storybook, '8.0.0');
    assert.equal(verified.workspace_direct_versions['apps/web'].react, '19.1.0');

    const verifiedExplicit = verifyInstalledProject(stagedRoot, {
      explicitVerifyModules: ['apps/web:react/package.json'],
    });
    assert.equal(verifiedExplicit.ok, true, verifiedExplicit.stderr_tail);
    assert.deepEqual(verifiedExplicit.verified_modules, ['apps/web:react/package.json']);

    removeInstallState(stagedRoot);
    assert.deepEqual(findNodeModulesDirs(projectDir(stagedRoot)), []);

  } finally {
    fs.rmSync(monoTestRoot, { recursive: true, force: true });
  }

  const fixtureBytes = fs.readFileSync(
    path.join(repoRoot, 'bench/audit-fixtures/t3-install/package.json'),
  );
  assert.equal(
    sha256(fixtureBytes),
    'fa994042232e39e73fd1c4436c5e90974b47c4656e9c4a742c3988c6097b9871',
  );
  // T3 fixture has no project install lifecycle scripts, so stripping leaves it byte-identical.
  assert.equal(
    Buffer.compare(stripInstallLifecycleScriptsFromManifest(fixtureBytes).buffer, fixtureBytes),
    0,
  );
  console.log('self-test passed');
}

function printHelp() {
  console.log(`Usage: node bench/scripts/run-t3-install-six-states.mjs [options]

Benchmark LPM and selected reference managers against single-package or
workspace/monorepo fixtures across up to eight install states.
Each state is prepared outside the measured interval, pre-state assertions
must pass, each comparison group runs its managers in a seeded random order
that the next sample reverses, every measured install verifies direct
dependencies and Node module resolution, and node_modules entry counts are
recorded outside the timed interval.

Linux benchmark setup note:
  Never place --work-dir or --output on a host-shared VM mount (such as macOS
  OrbStack/Docker /Users/... VirtioFS/FUSE mounts). Always use a native Linux
  filesystem (/tmp, /var/tmp, or dedicated ext4/btrfs/xfs) and install GNU
  /usr/bin/time for Peak RSS tracking.

Options:
  -n, --samples N      Samples per manager/state (default: 10)
      --timing-samples N  Separate LPM --timing samples per state (default: 3)
      --managers LIST  lpm,lpm-monitor,bun,pnpm,npm,aube,nub,deno,vlt,upm,yarn
                       (default: lpm,bun; must include lpm)
                       lpm-monitor adds an isolated monitor-mode entry to the same run
      --manager-bins FILE  JSON object mapping manager names to executable paths
      --lpm-bin PATH   LPM binary (default: target/release/lpm-rs)
      --lpm-firewall MODE  Explicit LPM firewall mode: off, monitor, or enforce
      --lpm-no-engine-strict  Pass --no-engine-strict to LPM (for fixtures with strict engines)
      --min-release-age DUR  Apply minimum release-age cooldown across supported managers
                             (lpm, lpm-monitor, bun, pnpm, npm, nub, deno, upm, yarn), e.g. 1d, 3d, 7d
      --lpm-release-age-policy MODE  LPM release-age policy: strict or direct
                             (defaults to strict when --min-release-age is set for parity)
      --scenarios LIST Comma-separated scenario IDs, "default" (6 states), or "all" (8 states)
                       Supported: first-install, fresh-checkout-warm-cache, stale-cache-warm,
                       expired-metadata-warm, ci-cold-cache, ci-warm-cache, installed-cache-gone,
                       up-to-date
      --stale-age-secs N  How long ago stale-cache-warm dates each manager's cache clocks, and how
                       far past expiry expired-metadata-warm sets its metadata (default: 7200).
                       Both rows support lpm, lpm-monitor, bun, pnpm, and npm; other managers
                       are recorded as unsupported without being seeded
      --verify-module SPEC  Explicit module specifier to resolve via Node createRequire
                            (repeatable; supports "<workspace-rel-dir>:<specifier>")
      --keep-project-scripts  Keep root/member install lifecycle scripts in staged manifests
                              (stripped by default so LPM matches --ignore-scripts parity)
      --fixture DIR    Override the fixture directory (single-package or workspace/monorepo)
      --output DIR     Result directory (default: /tmp/lpm-t3-six-*)
      --work-dir DIR   Separate temporary install directory (default: OUTPUT/work)
      --timeout-ms N   Per-install timeout (default: 600000)
      --order-seed S   Seed for the random manager order (default: random,
                       recorded in plan.json and reused by --resume)
      --resume         Continue an incomplete run without replacing completed attempts
      --keep-work      Preserve prepared projects in the work directory
      --max-load N     Wait while the 1-minute load average exceeds N
                       (default: 15% of logical CPUs, at least 1; not checked on Windows)
      --load-wait-secs N  How long to wait for the load to fall before refusing (default: 180)
      --allow-loaded   Start even on a busy machine
      --settle-ms N    Pause after each state's preparation and a filesystem sync, before
                       the measured install (default: 500)
      --self-test      Run harness unit checks without installing packages
  -h, --help           Show this help

Set LPM_NPM_FANOUT only to benchmark an explicit LPM metadata-concurrency
override.
`);
}
