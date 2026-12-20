#!/usr/bin/env node

/**
 * Multi-workload dev command benchmark harness for LPM CLI, Bun, pnpm, and npm.
 *
 * LINUX BENCHMARK ENVIRONMENT NOTE:
 * Never run this harness with `--work-dir` or `TMPDIR` on a host-shared VM
 * mount (such as macOS OrbStack/Docker `/Users/...` VirtioFS or FUSE bind
 * mounts). Always place `--work-dir` on a native Linux filesystem inside the
 * VM or Linux host (`/tmp`, `/var/tmp`, or a dedicated native ext4/btrfs/xfs
 * volume), and install GNU `/usr/bin/time` (`apt-get install -y time`) so
 * Linux peak RSS is recorded.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const REPO_ROOT = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));

const HOST_SHARED_LINUX_FS_RE =
  /^(virtiofs|fuse\.virtiofs|osxfs|fuse\.osxfs|9p|vboxsf|vmhgfs|prl_fs)$/i;

const PINNED_REPOS = {
  prettier: {
    repo: 'prettier/prettier',
    commit: '505faaa05e184559a406a2adc8597c838d64c2d1',
  },
  vite: {
    repo: 'vitejs/vite',
    commit: 'e89f649086e1fe3b5a8fa73185bffafdae01ed41',
  },
  hono: {
    repo: 'honojs/hono',
    commit: 'd21b2d8711dc2f88e45d86bf0fdbc0d910288965',
  },
  effect: {
    repo: 'Effect-TS/effect',
    commit: '62009306b802e4cb032a46b8f829e5b2759d0fdc',
  },
};

const TOOL_VERSIONS = {
  oxfmt: '0.83.0',
  oxlint: '1.98.0',
  'oxlint-tsgolint': '7.1.2000',
  typescript: '7.1.2',
  rolldown: '1.5.1',
  three: '0.187.0',
  esbuild: '0.28.2',
  tsx: '4.23.15',
};

const MANAGERS = ['lpm', 'bun', 'pnpm', 'npm'];

const DEFAULT_WORKLOADS = [
  'fmt-prettier',
  'fmt-vite',
  'check-hono-full',
  'check-hono-incremental',
  'lint-effect',
  'lint-effect-type-aware',
  'bundle-three10x',
  'test-bun',
  'test-node',
  'run-echo',
  'run-node',
  'exec-esbuild',
  'run-tsx',
];

function parseCliArgs(argv) {
  const { values } = parseArgs({
    args: argv,
    options: {
      'work-dir': { type: 'string' },
      output: { type: 'string' },
      lpm: { type: 'string' },
      bun: { type: 'string' },
      pnpm: { type: 'string' },
      npm: { type: 'string' },
      node: { type: 'string' },
      samples: { type: 'string', default: '7' },
      warmups: { type: 'string', default: '2' },
      workloads: { type: 'string' },
      'lpm-commit': { type: 'string' },
      'skip-load-wait': { type: 'boolean', default: false },
    },
    strict: true,
  });

  if (!values['work-dir']) throw new Error('Missing required --work-dir');
  if (!values.output) throw new Error('Missing required --output');

  const samples = Number.parseInt(values.samples, 10);
  const warmups = Number.parseInt(values.warmups, 10);
  if (!Number.isInteger(samples) || samples < 1) {
    throw new Error(`Invalid --samples: ${values.samples}`);
  }
  if (!Number.isInteger(warmups) || warmups < 0) {
    throw new Error(`Invalid --warmups: ${values.warmups}`);
  }

  const workloads = values.workloads
    ? values.workloads
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : DEFAULT_WORKLOADS;
  for (const id of workloads) {
    if (!DEFAULT_WORKLOADS.includes(id)) {
      throw new Error(`Unknown workload: ${id}`);
    }
  }

  return {
    workDir: path.resolve(values['work-dir']),
    output: path.resolve(values.output),
    bins: {
      lpm: resolveBin(values.lpm, 'lpm'),
      bun: resolveBin(values.bun, 'bun'),
      pnpm: resolveBin(values.pnpm, 'pnpm'),
      npm: resolveBin(values.npm, 'npm'),
      node: resolveBin(values.node, process.execPath),
    },
    samples,
    warmups,
    workloads,
    lpmCommit: values['lpm-commit'] || readGitHead(REPO_ROOT),
    skipLoadWait: values['skip-load-wait'],
  };
}

function resolveBin(explicit, fallback) {
  if (explicit) {
    const resolved = path.resolve(explicit);
    if (!fs.existsSync(resolved)) {
      throw new Error(`Binary not found: ${resolved}`);
    }
    return resolved;
  }
  if (path.isAbsolute(fallback) && fs.existsSync(fallback)) return fallback;
  const probe = spawnSync('which', [fallback], { encoding: 'utf8' });
  if (probe.status !== 0 || !probe.stdout.trim()) {
    throw new Error(`Could not locate binary on PATH: ${fallback}`);
  }
  return probe.stdout.trim().split('\n')[0];
}

function readGitHead(dir) {
  const res = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' });
  return res.status === 0 ? res.stdout.trim() : 'unknown';
}

function assertNativeFilesystem(dir) {
  fs.mkdirSync(dir, { recursive: true });
  if (process.platform !== 'linux') return 'apfs';
  const df = spawnSync('df', ['-T', dir], { encoding: 'utf8' });
  if (df.status !== 0) return 'unknown';
  const lines = df.stdout.trim().split('\n');
  const fsType = lines[lines.length - 1]?.trim().split(/\s+/)[1] || 'unknown';
  if (HOST_SHARED_LINUX_FS_RE.test(fsType)) {
    throw new Error(
      `Refusing to benchmark on host-shared Linux filesystem (${fsType}) at ${dir}. Use /tmp or a native ext4/btrfs/xfs volume.`,
    );
  }
  return fsType;
}

function detectHostInfo(workDir, bins, lpmCommit) {
  const filesystem = assertNativeFilesystem(workDir);
  let cpu = os.cpus()[0]?.model || 'unknown';
  if (process.platform === 'darwin') {
    const brand = spawnSync('sysctl', ['-n', 'machdep.cpu.brand_string'], { encoding: 'utf8' });
    if (brand.status === 0 && brand.stdout.trim()) cpu = brand.stdout.trim();
  } else if (process.platform === 'linux' && (!cpu || cpu === 'unknown')) {
    cpu = `${os.arch()} (${os.cpus().length} vCPUs)`;
  }

  const versionOf = (bin, args = ['--version']) => {
    const res = spawnSync(bin, args, {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${path.dirname(bins.node)}:${process.env.PATH || ''}` },
    });
    return (res.stdout || res.stderr || '').trim().split('\n')[0] || 'unknown';
  };

  return {
    platform: process.platform === 'darwin' ? 'macos' : 'linux',
    osPlatform: os.platform(),
    arch: os.arch(),
    kernel: os.release(),
    cpu,
    cpuCount: os.cpus().length,
    memoryGiB: Number((os.totalmem() / 1024 ** 3).toFixed(1)),
    filesystem,
    lpmCommit,
    versions: {
      lpm: versionOf(bins.lpm).replace(/^lpm\s+/i, ''),
      bun: versionOf(bins.bun),
      pnpm: versionOf(bins.pnpm),
      npm: versionOf(bins.npm),
      node: versionOf(bins.node).replace(/^v/, ''),
    },
    toolVersions: { ...TOOL_VERSIONS },
  };
}

function waitForQuietLoad(skip) {
  if (skip) return;
  const maxLoad = Math.max(4, os.cpus().length * 0.45);
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    const load1 = os.loadavg()[0];
    if (load1 <= maxLoad) return;
    console.log(`Waiting for host load to settle (${load1.toFixed(2)} > ${maxLoad.toFixed(2)})...`);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5_000);
  }
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function writeFile(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content);
}

function writeJson(filePath, value) {
  writeFile(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

function runChecked(cmd, args, options = {}) {
  const res = spawnSync(cmd, args, {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    ...options,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${cmd} ${args.join(' ')}\nstdout: ${(res.stdout || '').slice(-1000)}\nstderr: ${(res.stderr || '').slice(-1000)}`,
    );
  }
  return res;
}

function buildIsolatedEnv(root, bins, extra = {}) {
  const home = path.join(root, 'home');
  const tmp = path.join(root, 'tmp');
  const xdgCache = path.join(home, '.cache');
  const xdgConfig = path.join(home, '.config');
  const xdgData = path.join(home, '.local', 'share');
  const lpmHome = path.join(home, '.lpm');
  for (const d of [home, tmp, xdgCache, xdgConfig, xdgData, lpmHome]) {
    fs.mkdirSync(d, { recursive: true });
  }
  const pathDirs = [
    ...new Set([
      path.dirname(bins.lpm),
      path.dirname(bins.bun),
      path.dirname(bins.pnpm),
      path.dirname(bins.npm),
      path.dirname(bins.node),
      '/usr/local/bin',
      '/usr/bin',
      '/bin',
      '/usr/sbin',
      '/sbin',
    ]),
  ];
  return {
    PATH: pathDirs.join(path.delimiter),
    HOME: home,
    USERPROFILE: home,
    TMPDIR: tmp,
    TMP: tmp,
    TEMP: tmp,
    CI: '1',
    NO_COLOR: '1',
    TERM: 'dumb',
    LANG: 'en_US.UTF-8',
    XDG_CACHE_HOME: xdgCache,
    XDG_CONFIG_HOME: xdgConfig,
    XDG_DATA_HOME: xdgData,
    LPM_HOME: lpmHome,
    LPM_NO_UPDATE_CHECK: '1',
    BUN_INSTALL_CACHE_DIR: path.join(home, '.bun', 'install', 'cache'),
    PNPM_HOME: path.join(home, '.pnpm'),
    npm_config_userconfig: path.join(home, '.npmrc'),
    npm_config_cache: path.join(home, '.npm'),
    npm_config_update_notifier: 'false',
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_verify_deps_before_run: 'false',
    npm_config_manage_package_manager_versions: 'false',
    PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN: 'false',
    ...extra,
  };
}

function parsePeakRssMiB(stderrText) {
  if (process.platform === 'darwin') {
    const match = stderrText.match(/^\s*(\d+)\s+maximum resident set size/m);
    if (!match) return null;
    return Number(match[1]) / (1024 * 1024);
  }
  const match = stderrText.match(/Maximum resident set size \(kbytes\):\s*(\d+)/);
  if (!match) return null;
  return Number(match[1]) / 1024;
}

function measureOnce(program, args, { cwd, env, timeoutMs = 120_000 }) {
  const timeArgs =
    process.platform === 'darwin'
      ? ['-l', program, ...args]
      : ['-v', program, ...args];
  const start = process.hrtime.bigint();
  const res = spawnSync('/usr/bin/time', timeArgs, {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  });
  const wallMs = Number(process.hrtime.bigint() - start) / 1e6;
  const stderr = res.stderr || '';
  const peakRssMiB = parsePeakRssMiB(stderr);
  return {
    status: res.status,
    signal: res.signal,
    error: res.error ? res.error.message : null,
    wallMs,
    peakRssMiB,
    stdout: res.stdout || '',
    stderr,
  };
}

function summarizeSpread(values, decimals = 1) {
  assert.ok(values.length > 0, 'Cannot summarize empty sample array');
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median =
    sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const round = (v) => Number(v.toFixed(decimals));
  return {
    n: sorted.length,
    median: round(median),
    min: round(sorted[0]),
    max: round(sorted[sorted.length - 1]),
  };
}

function cloneAtCommit(repo, commit, destDir) {
  if (fs.existsSync(path.join(destDir, '.git'))) return;
  fs.mkdirSync(destDir, { recursive: true });
  runChecked('git', ['init', '-q'], { cwd: destDir });
  runChecked('git', ['remote', 'add', 'origin', `https://github.com/${repo}.git`], { cwd: destDir });
  runChecked('git', ['fetch', '--depth', '1', 'origin', commit], { cwd: destDir });
  runChecked('git', ['checkout', '-q', 'FETCH_HEAD'], { cwd: destDir });
}

function copyTreeExcludingGit(src, dst) {
  fs.rmSync(dst, { recursive: true, force: true });
  fs.cpSync(src, dst, {
    recursive: true,
    filter: (source) => path.basename(source) !== '.git',
  });
}

function countFiles(rootDir, exts = null) {
  let count = 0;
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === '.lpm') {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        if (!exts || exts.has(path.extname(entry.name))) count += 1;
      }
    }
  };
  walk(rootDir);
  return count;
}

function cleanForeignPmConfigs(dir) {
  for (const rel of ['package.json', path.join('packages', 'effect', 'package.json')]) {
    const pkgPath = path.join(dir, rel);
    if (!fs.existsSync(pkgPath)) continue;
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      let changed = false;
      if ('packageManager' in pkg) {
        delete pkg.packageManager;
        changed = true;
      }
      if (changed) writeJson(pkgPath, pkg);
    } catch {
      // Ignore non-JSON package files.
    }
  }
  for (const pmFile of ['pnpm-workspace.yaml', 'pnpm-lock.yaml', 'yarn.lock', '.yarnrc.yml', '.npmrc']) {
    fs.rmSync(path.join(dir, pmFile), { force: true });
  }
}

function linkLocalTools(projectDir, sharedToolsDir, binNames, pkgNames = []) {
  const nmDir = path.join(projectDir, 'node_modules');
  const binDir = path.join(nmDir, '.bin');
  fs.mkdirSync(binDir, { recursive: true });
  for (const name of binNames) {
    const src = path.join(sharedToolsDir, 'node_modules', '.bin', name);
    const dst = path.join(binDir, name);
    if (fs.existsSync(src) && !fs.existsSync(dst)) {
      fs.symlinkSync(src, dst);
    }
  }
  for (const pkg of pkgNames) {
    const src = path.join(sharedToolsDir, 'node_modules', pkg);
    const dst = path.join(nmDir, pkg);
    if (fs.existsSync(src) && !fs.existsSync(dst)) {
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.symlinkSync(src, dst);
    }
  }
}

function prepareSharedTools(workDir, bins, env) {
  const toolsDir = path.join(workDir, 'shared-tools');
  if (fs.existsSync(path.join(toolsDir, '.ready'))) return toolsDir;
  fs.mkdirSync(toolsDir, { recursive: true });
  writeJson(path.join(toolsDir, 'package.json'), {
    name: 'dev-bench-shared-tools',
    private: true,
    version: '0.0.0',
    dependencies: {
      oxfmt: TOOL_VERSIONS.oxfmt,
      oxlint: TOOL_VERSIONS.oxlint,
      'oxlint-tsgolint': TOOL_VERSIONS['oxlint-tsgolint'],
      typescript: TOOL_VERSIONS.typescript,
      rolldown: TOOL_VERSIONS.rolldown,
      three: TOOL_VERSIONS.three,
      esbuild: TOOL_VERSIONS.esbuild,
      tsx: TOOL_VERSIONS.tsx,
    },
  });
  console.log('Installing pinned local benchmark tools...');
  runChecked(bins.npm, ['install', '--no-audit', '--no-fund'], {
    cwd: toolsDir,
    env,
    timeout: 240_000,
  });
  writeFile(path.join(toolsDir, '.ready'), `${new Date().toISOString()}\n`);
  return toolsDir;
}

function prewarmLpmManagedTools(workDir, bins, env) {
  console.log('Pre-warming LPM managed native tools (oxfmt, oxlint, oxlint-tsgolint, tsgo, rolldown)...');
  const warmDir = path.join(workDir, 'lpm-prewarm');
  fs.mkdirSync(warmDir, { recursive: true });
  writeJson(path.join(warmDir, 'package.json'), {
    name: 'lpm-prewarm',
    private: true,
    version: '0.0.0',
    type: 'module',
  });
  writeJson(path.join(warmDir, 'tsconfig.json'), {
    compilerOptions: { target: 'ES2022', module: 'ESNext', strict: true, noEmit: true },
    include: ['index.ts'],
  });
  writeFile(path.join(warmDir, 'index.ts'), 'export const answer: number = 42;\n');
  runChecked(bins.lpm, ['fmt', '--check', 'index.ts'], { cwd: warmDir, env, timeout: 180_000 });
  runChecked(bins.lpm, ['lint', 'index.ts'], { cwd: warmDir, env, timeout: 180_000 });
  runChecked(bins.lpm, ['lint', '--type-aware', 'index.ts'], { cwd: warmDir, env, timeout: 180_000 });
  runChecked(bins.lpm, ['check', '--engine=tsgo', '--noEmit'], { cwd: warmDir, env, timeout: 180_000 });
  runChecked(
    bins.lpm,
    ['bundle', '--entry', 'index.ts', '--out-dir', 'dist', '--format', 'esm'],
    {
      cwd: warmDir,
      env,
      timeout: 180_000,
    },
  );
}

function prepareFmtFixture(workDir, sharedToolsDir, bins, env, repoKey) {
  const { repo, commit } = PINNED_REPOS[repoKey];
  const baseDir = path.join(workDir, 'clones', repoKey);
  cloneAtCommit(repo, commit, baseDir);

  const oxfmtDir = path.join(workDir, 'fixtures', `fmt-${repoKey}-oxfmt`);
  const bunDir = path.join(workDir, 'fixtures', `fmt-${repoKey}-bun`);

  if (!fs.existsSync(path.join(oxfmtDir, '.ready'))) {
    console.log(`Preparing fmt-${repoKey} fixture...`);
    copyTreeExcludingGit(baseDir, oxfmtDir);
    cleanForeignPmConfigs(oxfmtDir);
    // Remove JS/TS oxfmt configs if present so pure native oxfmt runs consistently.
    for (const cfg of ['oxfmt.config.ts', 'oxfmt.config.mts', 'oxfmt.config.js', 'oxfmt.config.mjs']) {
      fs.rmSync(path.join(oxfmtDir, cfg), { force: true });
    }
    // Remove intentionally malformed syntax-error test fixtures so both Oxfmt and Bun formatters
    // validate the exact same valid file tree with exit code 0.
    if (repoKey === 'vite') {
      fs.rmSync(
        path.join(oxfmtDir, 'packages', 'vite', 'src', 'node', '__tests__', 'plugins', 'fixtures', 'css-url-imports', 'nested', '_collision.scss'),
        { force: true },
      );
    }
    linkLocalTools(oxfmtDir, sharedToolsDir, ['oxfmt'], ['oxfmt']);
    // Format once with oxfmt so --check exits 0 cleanly across the entire tree.
    const fmtRun = spawnSync(bins.lpm, ['fmt', '.'], { cwd: oxfmtDir, env, encoding: 'utf8', timeout: 120_000 });
    if (fmtRun.status !== 0) {
      const ignorePath = path.join(oxfmtDir, '.prettierignore');
      const extraIgnores = '\ntests/\ntest/\nfixtures/\nplayground/\n';
      fs.appendFileSync(ignorePath, extraIgnores);
      runChecked(bins.lpm, ['fmt', '.'], { cwd: oxfmtDir, env, timeout: 120_000 });
    }
    runChecked(bins.lpm, ['fmt', '--check', '.'], { cwd: oxfmtDir, env, timeout: 120_000 });
    writeFile(path.join(oxfmtDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  if (!fs.existsSync(path.join(bunDir, '.ready'))) {
    copyTreeExcludingGit(oxfmtDir, bunDir);
    fs.rmSync(path.join(bunDir, '.ready'), { force: true });
    runChecked(bins.bun, ['fmt', '--no-script', '.'], {
      cwd: bunDir,
      env,
      timeout: 120_000,
    });
    runChecked(bins.bun, ['fmt', '--no-script', '--check', '.'], {
      cwd: bunDir,
      env,
      timeout: 120_000,
    });
    writeFile(path.join(bunDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  // Count files checked by oxfmt --list-different / doctor info (or all supported source files)
  const totalFiles = countFiles(
    oxfmtDir,
    new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.json', '.jsonc', '.css', '.scss', '.html', '.md', '.mdx', '.yml', '.yaml', '.vue', '.svelte', '.graphql']),
  );

  return {
    meta: { repo, commit, files: totalFiles },
    commands: {
      lpm: { bin: bins.lpm, args: ['fmt', '--check', '.'], cwd: oxfmtDir },
      bun: { bin: bins.bun, args: ['fmt', '--no-script', '--check', '.'], cwd: bunDir },
      pnpm: { bin: bins.pnpm, args: ['exec', 'oxfmt', '--check', '.'], cwd: oxfmtDir },
      npm: { bin: bins.npm, args: ['exec', '--no', '--', 'oxfmt', '--check', '.'], cwd: oxfmtDir },
    },
    validate: (res) => res.status === 0,
  };
}

function prepareHonoCheckFixture(workDir, sharedToolsDir, bins, env) {
  const { repo, commit } = PINNED_REPOS.hono;
  const baseDir = path.join(workDir, 'clones', 'hono');
  cloneAtCommit(repo, commit, baseDir);

  const honoDir = path.join(workDir, 'fixtures', 'check-hono');
  if (!fs.existsSync(path.join(honoDir, '.ready'))) {
    console.log('Preparing check-hono fixture...');
    copyTreeExcludingGit(baseDir, honoDir);
    // Replace typescript with pinned 7.1.2 so lpm (tsgo 7.1.2), pnpm (tsc 7.1.2), and npm (tsc 7.1.2)
    // run the exact same native TypeScript 7.1.2 compiler.
    const pkgPath = path.join(honoDir, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkg.devDependencies) {
      pkg.devDependencies.typescript = TOOL_VERSIONS.typescript;
      delete pkg.devDependencies['@typescript/native-preview'];
    }
    delete pkg.packageManager;
    writeJson(pkgPath, pkg);
    // Install Hono dependencies (types, etc.) cleanly with scripts disabled.
    runChecked(bins.bun, ['install', '--ignore-scripts'], {
      cwd: honoDir,
      env,
      timeout: 180_000,
    });
    // Ensure node_modules/.bin/tsc points to typescript 7.1.2
    const tscCheck = spawnSync(path.join(honoDir, 'node_modules', '.bin', 'tsc'), ['--version'], {
      cwd: honoDir,
      env,
      encoding: 'utf8',
    });
    console.log(`Hono local tsc version: ${(tscCheck.stdout || '').trim()}`);
    writeFile(path.join(honoDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  const tsFiles = countFiles(path.join(honoDir, 'src'), new Set(['.ts', '.tsx']));
  const cacheDir = path.join(workDir, 'check-caches');
  fs.mkdirSync(cacheDir, { recursive: true });

  const fullWorkload = {
    meta: { repo, commit, tsconfig: 'tsconfig.build.json', tsFiles: 157 },
    commands: {
      lpm: {
        bin: bins.lpm,
        args: ['check', '--engine=tsgo', '-p', 'tsconfig.build.json', '--noEmit'],
        cwd: honoDir,
        beforeEach: () => fs.rmSync(path.join(honoDir, '.lpm', 'cache', 'check'), { recursive: true, force: true }),
      },
      bun: {
        bin: bins.bun,
        args: ['check', '--no-script', '-p', 'tsconfig.build.json', '--force'],
        cwd: honoDir,
      },
      pnpm: {
        bin: bins.pnpm,
        args: ['exec', 'tsc', '-p', 'tsconfig.build.json', '--noEmit'],
        cwd: honoDir,
      },
      npm: {
        bin: bins.npm,
        args: ['exec', '--no', '--', 'tsc', '-p', 'tsconfig.build.json', '--noEmit'],
        cwd: honoDir,
      },
    },
    validate: (res) => res.status === 0,
  };

  const pnpmBuildInfo = path.join(cacheDir, 'pnpm-hono.tsbuildinfo');
  const npmBuildInfo = path.join(cacheDir, 'npm-hono.tsbuildinfo');
  const incWorkload = {
    meta: { repo, commit, tsconfig: 'tsconfig.build.json', tsFiles: 157 },
    commands: {
      lpm: {
        bin: bins.lpm,
        args: ['check', '--engine=tsgo', '-p', 'tsconfig.build.json', '-i', '--noEmit'],
        cwd: honoDir,
      },
      bun: {
        bin: bins.bun,
        args: ['check', '--no-script', '-p', 'tsconfig.build.json', '-i'],
        cwd: honoDir,
      },
      pnpm: {
        bin: bins.pnpm,
        args: ['exec', 'tsc', '-p', 'tsconfig.build.json', '-i', '--noEmit', '--tsBuildInfoFile', pnpmBuildInfo],
        cwd: honoDir,
      },
      npm: {
        bin: bins.npm,
        args: ['exec', '--no', '--', 'tsc', '-p', 'tsconfig.build.json', '-i', '--noEmit', '--tsBuildInfoFile', npmBuildInfo],
        cwd: honoDir,
      },
    },
    validate: (res) => res.status === 0,
  };

  return { fullWorkload, incWorkload };
}

function prepareEffectLintFixture(workDir, sharedToolsDir, bins, env) {
  const { repo, commit } = PINNED_REPOS.effect;
  const baseDir = path.join(workDir, 'clones', 'effect');
  cloneAtCommit(repo, commit, baseDir);

  const effectDir = path.join(workDir, 'fixtures', 'lint-effect');
  if (!fs.existsSync(path.join(effectDir, '.ready'))) {
    console.log('Preparing lint-effect fixture...');
    copyTreeExcludingGit(baseDir, effectDir);
    cleanForeignPmConfigs(effectDir);
    // Remove Effect's monorepo .oxlintrc.json which references unbuilt workspace plugin @effect/oxc/oxlint.
    fs.rmSync(path.join(effectDir, '.oxlintrc.json'), { force: true });
    const pkgDir = fs.existsSync(path.join(effectDir, 'packages', 'effect', 'src'))
      ? path.join(effectDir, 'packages', 'effect')
      : effectDir;
    fs.rmSync(path.join(pkgDir, '.oxlintrc.json'), { force: true });
    // Replace pkgDir's tsconfig.json with a clean standalone config so lpm, bun, pnpm, and npm
    // all run type-aware linting against the exact same tsconfig without workspace build artifacts.
    writeJson(path.join(pkgDir, 'tsconfig.json'), {
      compilerOptions: {
        target: 'ES2022',
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        noEmit: true,
        skipLibCheck: true,
      },
      include: ['src/**/*.ts'],
    });
    // Link local oxlint + oxlint-tsgolint binaries and packages for pnpm/npm.
    for (const targetRoot of [effectDir, pkgDir]) {
      linkLocalTools(targetRoot, sharedToolsDir, ['oxlint', 'tsgolint'], ['oxlint', 'oxlint-tsgolint']);
    }
    writeFile(path.join(effectDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  const pkgDir = fs.existsSync(path.join(effectDir, 'packages', 'effect', 'src'))
    ? path.join(effectDir, 'packages', 'effect')
    : effectDir;
  const tsFiles = countFiles(path.join(pkgDir, 'src'), new Set(['.ts', '.tsx']));

  // Linter runs may return 0 or 1 when upstream source has lint findings; validate that the tool
  // actually linted the full file set without config or tsconfig errors.
  const validateOxlint = (res) => {
    const out = res.stdout + res.stderr;
    return (
      (res.status === 0 || res.status === 1) &&
      /Finished in \d.*on 90\d files/i.test(out) &&
      !/Failed to parse oxlint configuration/i.test(out)
    );
  };
  const validateBunLint = (res) => {
    const out = res.stdout + res.stderr;
    return (
      (res.status === 0 || res.status === 1) &&
      /Linted 90\d files/i.test(out) &&
      !/tsconfig-error|Cannot use the configuration/i.test(out)
    );
  };

  const lintWorkload = {
    meta: { repo, commit, target: 'packages/effect/src', tsFiles },
    commands: {
      lpm: { bin: bins.lpm, args: ['lint', 'src'], cwd: pkgDir },
      bun: { bin: bins.bun, args: ['lint', '--no-script', 'src'], cwd: pkgDir },
      pnpm: { bin: bins.pnpm, args: ['exec', 'oxlint', 'src'], cwd: pkgDir },
      npm: { bin: bins.npm, args: ['exec', '--no', '--', 'oxlint', 'src'], cwd: pkgDir },
    },
    validate: (res, manager) => (manager === 'bun' ? validateBunLint(res) : validateOxlint(res)),
  };

  const typeAwareWorkload = {
    meta: { repo, commit, target: 'packages/effect/src', tsFiles },
    commands: {
      lpm: {
        bin: bins.lpm,
        args: ['lint', '--type-aware', 'src'],
        cwd: pkgDir,
      },
      bun: {
        bin: bins.bun,
        args: ['lint', '--no-script', '--type-aware', 'src'],
        cwd: pkgDir,
      },
      pnpm: {
        bin: bins.pnpm,
        args: ['exec', 'oxlint', '--type-aware', 'src'],
        cwd: pkgDir,
      },
      npm: {
        bin: bins.npm,
        args: ['exec', '--no', '--', 'oxlint', '--type-aware', 'src'],
        cwd: pkgDir,
      },
    },
    validate: (res, manager) => (manager === 'bun' ? validateBunLint(res) : validateOxlint(res)),
  };

  return { lintWorkload, typeAwareWorkload };
}

function prepareThree10xFixture(workDir, sharedToolsDir, bins) {
  const dir = path.join(workDir, 'fixtures', 'bundle-three10x');
  if (!fs.existsSync(path.join(dir, '.ready'))) {
    console.log('Preparing bundle-three10x fixture...');
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    const threeDir = path.join(sharedToolsDir, 'node_modules', 'three', 'build');
    const threeModule = path.join(threeDir, 'three.module.js');
    const threeCore = path.join(threeDir, 'three.core.js');
    assert.ok(fs.existsSync(threeModule), `Missing three.module.js at ${threeModule}`);
    assert.ok(fs.existsSync(threeCore), `Missing three.core.js at ${threeCore}`);
    const moduleContent = fs.readFileSync(threeModule, 'utf8');
    const coreContent = fs.readFileSync(threeCore, 'utf8');
    let entry = '';
    for (let i = 1; i <= 10; i += 1) {
      writeFile(path.join(dir, 'src', `copy${i}`, 'three.module.js'), moduleContent);
      writeFile(path.join(dir, 'src', `copy${i}`, 'three.core.js'), coreContent);
      entry += `export * as copy${i} from './src/copy${i}/three.module.js';\n`;
    }
    writeFile(path.join(dir, 'entry.js'), entry);
    writeJson(path.join(dir, 'package.json'), {
      name: 'bench-three10x',
      private: true,
      version: '0.0.0',
      type: 'module',
    });
    linkLocalTools(dir, sharedToolsDir, ['rolldown'], ['rolldown']);
    writeFile(path.join(dir, '.ready'), `${new Date().toISOString()}\n`);
  }

  const outDirFor = (m) => path.join(dir, `dist-${m}`);
  return {
    meta: { threeVersion: TOOL_VERSIONS.three, copies: 10 },
    commands: {
      lpm: {
        bin: bins.lpm,
        args: [
          'bundle',
          '--entry',
          'entry.js',
          '--out-dir',
          outDirFor('lpm'),
          '--format',
          'esm',
          '--minify',
          '--sourcemap',
        ],
        cwd: dir,
        beforeEach: () => fs.rmSync(outDirFor('lpm'), { recursive: true, force: true }),
      },
      bun: {
        bin: bins.bun,
        args: ['build', 'entry.js', '--outdir', outDirFor('bun'), '--format', 'esm', '--minify', '--sourcemap'],
        cwd: dir,
        beforeEach: () => fs.rmSync(outDirFor('bun'), { recursive: true, force: true }),
      },
      pnpm: {
        bin: bins.pnpm,
        args: ['exec', 'rolldown', 'entry.js', '-d', outDirFor('pnpm'), '-f', 'esm', '--minify', '--sourcemap'],
        cwd: dir,
        beforeEach: () => fs.rmSync(outDirFor('pnpm'), { recursive: true, force: true }),
      },
      npm: {
        bin: bins.npm,
        args: ['exec', '--no', '--', 'rolldown', 'entry.js', '-d', outDirFor('npm'), '-f', 'esm', '--minify', '--sourcemap'],
        cwd: dir,
        beforeEach: () => fs.rmSync(outDirFor('npm'), { recursive: true, force: true }),
      },
    },
    validate: (res, manager) => {
      if (res.status !== 0) return false;
      const outJs = path.join(outDirFor(manager), 'entry.js');
      const outMap = path.join(outDirFor(manager), 'entry.js.map');
      return fs.existsSync(outJs) && fs.statSync(outJs).size > 1_000_000 && fs.existsSync(outMap);
    },
  };
}

function prepareTestAndScriptFixtures(workDir, sharedToolsDir, bins, env) {
  // 1. Zero-config bun:test fixture
  const bunTestDir = path.join(workDir, 'fixtures', 'test-bun');
  if (!fs.existsSync(path.join(bunTestDir, '.ready'))) {
    fs.mkdirSync(bunTestDir, { recursive: true });
    writeJson(path.join(bunTestDir, 'package.json'), {
      name: 'bench-test-bun',
      private: true,
      version: '0.0.0',
      type: 'module',
    });
    writeFile(path.join(bunTestDir, 'bunfig.toml'), '[test]\n');
    writeFile(
      path.join(bunTestDir, 'math.test.ts'),
      'import { expect, test } from "bun:test";\ntest("adds", () => { expect(1 + 2).toBe(3); });\n',
    );
    writeFile(path.join(bunTestDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  // 2. node:test fixture (zero-config for lpm, scripts.test="node --test" for pnpm/npm)
  const nodeTestZeroDir = path.join(workDir, 'fixtures', 'test-node-zero');
  const nodeTestScriptDir = path.join(workDir, 'fixtures', 'test-node-script');
  if (!fs.existsSync(path.join(nodeTestZeroDir, '.ready'))) {
    fs.mkdirSync(path.join(nodeTestZeroDir, 'test'), { recursive: true });
    writeJson(path.join(nodeTestZeroDir, 'package.json'), {
      name: 'bench-test-node',
      private: true,
      version: '0.0.0',
      type: 'module',
    });
    writeFile(
      path.join(nodeTestZeroDir, 'test', 'math.test.mjs'),
      'import test from "node:test";\nimport assert from "node:assert/strict";\ntest("adds", () => { assert.equal(1 + 2, 3); });\n',
    );
    writeFile(path.join(nodeTestZeroDir, '.ready'), `${new Date().toISOString()}\n`);
  }
  if (!fs.existsSync(path.join(nodeTestScriptDir, '.ready'))) {
    copyTreeExcludingGit(nodeTestZeroDir, nodeTestScriptDir);
    fs.rmSync(path.join(nodeTestScriptDir, '.ready'), { force: true });
    writeJson(path.join(nodeTestScriptDir, 'package.json'), {
      name: 'bench-test-node',
      private: true,
      version: '0.0.0',
      type: 'module',
      scripts: { test: 'node --test' },
    });
    writeFile(path.join(nodeTestScriptDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  // 3. Script, local bin, and warm TSX app fixture (same workload as run-dev-command-suite.mjs)
  const scriptDir = path.join(workDir, 'fixtures', 'dev-scripts');
  if (!fs.existsSync(path.join(scriptDir, '.ready'))) {
    fs.mkdirSync(path.join(scriptDir, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(scriptDir, 'node_modules', 'react'), { recursive: true });
    writeJson(path.join(scriptDir, 'node_modules', 'react', 'package.json'), {
      name: 'react',
      version: '0.0.0',
      type: 'module',
      exports: {
        './jsx-runtime': './jsx-runtime.js',
        './jsx-dev-runtime': './jsx-runtime.js',
      },
    });
    writeFile(
      path.join(scriptDir, 'node_modules', 'react', 'jsx-runtime.js'),
      'export const Fragment = "Fragment";\nexport function jsx(type, props, key) { return { type, props: props || {}, key: key ?? null }; }\nexport const jsxs = jsx;\nexport const jsxDEV = jsx;\n',
    );
    writeJson(path.join(scriptDir, 'package.json'), {
      name: 'dev-command-bench',
      private: true,
      version: '0.0.0',
      type: 'module',
      scripts: {
        noop: 'echo hi',
        'node-noop': 'node -e "process.stdout.write(\'node-noop\\n\')"',
      },
    });
    writeJson(path.join(scriptDir, 'tsconfig.json'), {
      compilerOptions: {
        target: 'ES2022',
        moduleResolution: 'bundler',
        jsx: 'react-jsx',
        jsxImportSource: 'react',
      },
    });
    let entry = '';
    for (let i = 0; i < 10; i += 1) {
      writeFile(
        path.join(scriptDir, 'scripts', `module-${i}.tsx`),
        `export function view${i}(): JSX.Element {\n  return <span data-index="${i}">module-${i}</span>;\n}\n`,
      );
      entry += `import { view${i} } from "./module-${i}.tsx";\n`;
    }
    entry += `const nodes: JSX.Element[] = [${Array.from({ length: 10 }, (_, i) => `view${i}()`).join(', ')}];\n`;
    entry +=
      'if (nodes.length !== 10 || nodes.some((n, i) => n.type !== "span" || n.props.children !== `module-${i}`)) throw new Error("Invalid JSX result");\nconsole.log(nodes.length);\n';
    writeFile(path.join(scriptDir, 'scripts', 'entry.tsx'), entry);
    linkLocalTools(scriptDir, sharedToolsDir, ['esbuild', 'tsx']);
    // Pre-warm lpm TS cache once outside measured interval
    runChecked(bins.lpm, ['scripts/entry.tsx'], { cwd: scriptDir, env });
    writeFile(path.join(scriptDir, '.ready'), `${new Date().toISOString()}\n`);
  }

  return {
    'test-bun': {
      meta: { files: 1, runner: 'bun:test' },
      commands: {
        lpm: { bin: bins.lpm, args: ['test'], cwd: bunTestDir },
        bun: { bin: bins.bun, args: ['test'], cwd: bunTestDir },
        pnpm: { missing: 'na', reason: 'Requires a scripts.test entry in package.json.' },
        npm: { missing: 'na', reason: 'Requires a scripts.test entry in package.json.' },
      },
      validate: (res) => res.status === 0,
    },
    'test-node': {
      meta: { files: 1, runner: 'node:test' },
      commands: {
        lpm: { bin: bins.lpm, args: ['test'], cwd: nodeTestZeroDir },
        bun: { bin: bins.bun, args: ['run', 'test'], cwd: nodeTestScriptDir },
        pnpm: { bin: bins.pnpm, args: ['test'], cwd: nodeTestScriptDir },
        npm: { bin: bins.npm, args: ['test'], cwd: nodeTestScriptDir },
      },
      validate: (res) => res.status === 0,
    },
    'run-echo': {
      meta: { script: 'echo hi' },
      commands: {
        lpm: { bin: bins.lpm, args: ['run', 'noop'], cwd: scriptDir },
        bun: { bin: bins.bun, args: ['run', 'noop'], cwd: scriptDir },
        pnpm: { bin: bins.pnpm, args: ['run', 'noop'], cwd: scriptDir },
        npm: { bin: bins.npm, args: ['run', 'noop'], cwd: scriptDir },
      },
      validate: (res) => res.status === 0 && res.stdout.includes('hi'),
    },
    'run-node': {
      meta: { script: 'node -e ...' },
      commands: {
        lpm: { bin: bins.lpm, args: ['run', 'node-noop'], cwd: scriptDir },
        bun: { bin: bins.bun, args: ['run', 'node-noop'], cwd: scriptDir },
        pnpm: { bin: bins.pnpm, args: ['run', 'node-noop'], cwd: scriptDir },
        npm: { bin: bins.npm, args: ['run', 'node-noop'], cwd: scriptDir },
      },
      validate: (res) => res.status === 0 && res.stdout.includes('node-noop'),
    },
    'exec-esbuild': {
      meta: { tool: `esbuild@${TOOL_VERSIONS.esbuild}` },
      commands: {
        lpm: { bin: bins.lpm, args: ['exec', 'esbuild', '--version'], cwd: scriptDir },
        bun: { bin: bins.bun, args: ['run', 'esbuild', '--version'], cwd: scriptDir },
        pnpm: { bin: bins.pnpm, args: ['exec', 'esbuild', '--version'], cwd: scriptDir },
        npm: { bin: bins.npm, args: ['exec', '--no', '--', 'esbuild', '--version'], cwd: scriptDir },
      },
      validate: (res) => res.status === 0 && res.stdout.includes(TOOL_VERSIONS.esbuild),
    },
    'run-tsx': {
      meta: { modules: 10, tool: `tsx@${TOOL_VERSIONS.tsx}` },
      commands: {
        lpm: { bin: bins.lpm, args: ['scripts/entry.tsx'], cwd: scriptDir },
        bun: { bin: bins.bun, args: ['scripts/entry.tsx'], cwd: scriptDir },
        pnpm: { bin: bins.pnpm, args: ['exec', 'tsx', 'scripts/entry.tsx'], cwd: scriptDir },
        npm: { bin: bins.npm, args: ['exec', '--no', '--', 'tsx', 'scripts/entry.tsx'], cwd: scriptDir },
      },
      validate: (res) => res.status === 0 && res.stdout.trim().split('\n').some((l) => l.trim() === '10'),
    },
  };
}

function roundOrder(managers, round) {
  const offset = round % managers.length;
  const rotated = [...managers.slice(offset), ...managers.slice(0, offset)];
  return round % 2 === 1 ? rotated.reverse() : rotated;
}

function runWorkload(id, spec, { samples, warmups, env }) {
  console.log(`\n=== Workload: ${id} ===`);
  const activeManagers = MANAGERS.filter((m) => !spec.commands[m]?.missing);
  const perManager = Object.fromEntries(
    MANAGERS.map((m) => [
      m,
      spec.commands[m]?.missing
        ? { status: spec.commands[m].missing, reason: spec.commands[m].reason }
        : { wallMs: [], peakRssMiB: [], failures: [] },
    ]),
  );

  // Warmups
  for (let w = 0; w < warmups; w += 1) {
    for (const manager of activeManagers) {
      const cmd = spec.commands[manager];
      if (cmd.beforeEach) cmd.beforeEach();
      const res = measureOnce(cmd.bin, cmd.args, { cwd: cmd.cwd, env });
      if (w === 0 && !spec.validate(res, manager)) {
        console.log(
          `  [warmup fail] ${manager}: exit=${res.status} err=${res.error} stderr=${res.stderr.slice(0, 240).replace(/\n/g, ' ')}`,
        );
      }
      sleepMs(80);
    }
  }

  // Measured rounds in rotated/reversed order
  for (let r = 0; r < samples; r += 1) {
    for (const manager of roundOrder(activeManagers, r)) {
      const cmd = spec.commands[manager];
      if (cmd.beforeEach) cmd.beforeEach();
      const res = measureOnce(cmd.bin, cmd.args, { cwd: cmd.cwd, env });
      if (spec.validate(res, manager)) {
        perManager[manager].wallMs.push(res.wallMs);
        if (res.peakRssMiB !== null) perManager[manager].peakRssMiB.push(res.peakRssMiB);
      } else {
        perManager[manager].failures.push({
          round: r + 1,
          status: res.status,
          error: res.error,
          stderr: res.stderr.slice(0, 400),
        });
      }
      sleepMs(100);
    }
  }

  const results = {};
  for (const manager of MANAGERS) {
    const entry = perManager[manager];
    if (entry.status) {
      results[manager] = { status: entry.status, reason: entry.reason };
      console.log(`  ${manager.padEnd(5)} -> ${entry.status} (${entry.reason})`);
      continue;
    }
    if (entry.wallMs.length === 0) {
      results[manager] = {
        status: 'failed',
        reason: entry.failures[0]?.stderr?.split('\n')[0] || 'No sample completed cleanly.',
        failures: entry.failures,
      };
      console.log(`  ${manager.padEnd(5)} -> FAILED (${results[manager].reason})`);
      continue;
    }
    const time = summarizeSpread(entry.wallMs, 1);
    const memory = entry.peakRssMiB.length > 0 ? summarizeSpread(entry.peakRssMiB, 1) : null;
    results[manager] = {
      status: 'ok',
      time,
      memory,
      samplesWallMs: entry.wallMs.map((v) => Number(v.toFixed(2))),
      samplesPeakRssMiB: entry.peakRssMiB.map((v) => Number(v.toFixed(2))),
      failedSamples: entry.failures.length,
    };
    const memText = memory ? ` | ${memory.median.toFixed(1)} MiB` : '';
    console.log(
      `  ${manager.padEnd(5)} -> ${time.median.toFixed(1)}ms (min ${time.min.toFixed(1)}, max ${time.max.toFixed(1)})${memText}`,
    );
  }

  return {
    id,
    meta: spec.meta,
    results,
  };
}

function main() {
  const cfg = parseCliArgs(process.argv.slice(2));
  const host = detectHostInfo(cfg.workDir, cfg.bins, cfg.lpmCommit);
  const env = buildIsolatedEnv(cfg.workDir, cfg.bins);

  console.log(`Platform: ${host.platform} (${host.cpu}, ${host.memoryGiB} GiB, ${host.filesystem})`);
  console.log(`Versions: ${JSON.stringify(host.versions)}`);

  waitForQuietLoad(cfg.skipLoadWait);

  const sharedToolsDir = prepareSharedTools(cfg.workDir, cfg.bins, env);
  prewarmLpmManagedTools(cfg.workDir, cfg.bins, env);

  const specs = {};
  if (cfg.workloads.includes('fmt-prettier')) {
    specs['fmt-prettier'] = prepareFmtFixture(cfg.workDir, sharedToolsDir, cfg.bins, env, 'prettier');
  }
  if (cfg.workloads.includes('fmt-vite')) {
    specs['fmt-vite'] = prepareFmtFixture(cfg.workDir, sharedToolsDir, cfg.bins, env, 'vite');
  }
  if (
    cfg.workloads.includes('check-hono-full') ||
    cfg.workloads.includes('check-hono-incremental')
  ) {
    const { fullWorkload, incWorkload } = prepareHonoCheckFixture(
      cfg.workDir,
      sharedToolsDir,
      cfg.bins,
      env,
    );
    specs['check-hono-full'] = fullWorkload;
    specs['check-hono-incremental'] = incWorkload;
  }
  if (
    cfg.workloads.includes('lint-effect') ||
    cfg.workloads.includes('lint-effect-type-aware')
  ) {
    const { lintWorkload, typeAwareWorkload } = prepareEffectLintFixture(
      cfg.workDir,
      sharedToolsDir,
      cfg.bins,
      env,
    );
    specs['lint-effect'] = lintWorkload;
    specs['lint-effect-type-aware'] = typeAwareWorkload;
  }
  if (cfg.workloads.includes('bundle-three10x')) {
    specs['bundle-three10x'] = prepareThree10xFixture(cfg.workDir, sharedToolsDir, cfg.bins);
  }
  const smallSpecs = prepareTestAndScriptFixtures(cfg.workDir, sharedToolsDir, cfg.bins, env);
  Object.assign(specs, smallSpecs);

  const workloads = {};
  for (const id of cfg.workloads) {
    workloads[id] = runWorkload(id, specs[id], {
      samples: cfg.samples,
      warmups: cfg.warmups,
      env,
    });
  }

  const report = {
    schema: 1,
    measuredAt: new Date().toISOString(),
    harnessSha256: crypto.createHash('sha256').update(fs.readFileSync(SCRIPT_PATH)).digest('hex'),
    samples: cfg.samples,
    warmups: cfg.warmups,
    orderScheme: 'rotate-reverse-pairs-v1',
    host,
    pinnedRepos: PINNED_REPOS,
    workloads,
  };

  writeJson(cfg.output, report);
  console.log(`\nWrote benchmark report to ${cfg.output}`);
}

main();
