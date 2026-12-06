#!/usr/bin/env node

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const harness = fileURLToPath(new URL('./run-t3-install-six-states.mjs', import.meta.url));
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lpm-six-state-integration-'));
const output = path.join(root, 'results');
const fixture = path.join(root, 'fixture');
const lpm = path.join(root, 'fake-lpm.cjs');
const aube = path.join(root, 'fake-aube.cjs');
const bins = path.join(root, 'bins.json');
const versionProbeLog = path.join(root, 'version-probes.jsonl');
const aubeInstallLog = path.join(root, 'aube-installs.log');
// What each install found in its cache when it started, keyed by its home.
const clockLog = path.join(root, 'cache-clocks.jsonl');
// The first bytes of a manifest Bun 1.4.5 wrote (cache format v0.0.8); the
// expiry is the u32 at offset 96.
const REAL_BUN_MANIFEST_HEAD = '23212f7573722f62696e2f656e762062756e0a62756e2d6e706d2d6d616e69666573742d63616368652d76302e302e380acd5fff1e1f4d1e9c1a00000000000000000000000000006f0300001d0000808c03000024000080b003000018000080cb05156b00000000';
const readClocks = () => fs.readFileSync(clockLog, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
const clocksFor = (cell) => readClocks().filter((entry) => path.basename(path.dirname(entry.home)) === cell);
// CI runners are busy right after a build; these runs measure nothing.
const quietMachineArgs = ['--allow-loaded', '--settle-ms', '0'];
const writeJson = (name, value) => fs.writeFileSync(name, JSON.stringify(value));
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(output, name), 'utf8'));

try {
  fs.mkdirSync(fixture);
  writeJson(path.join(fixture, 'package.json'), { dependencies: { next: '1.0.0' } });
  fs.writeFileSync(lpm, `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
if (process.argv.includes('--version')) {
  fs.appendFileSync(${JSON.stringify(versionProbeLog)}, JSON.stringify({ manager: 'lpm', token_present: process.env.LPM_TOKEN !== undefined }) + '\\n');
  console.log('fake-lpm 1.0.0'); process.exit(0);
}
if (!['monitor', 'off'].includes(process.env.LPM_NPM_FIREWALL)) throw new Error('missing firewall override');
const monitor = process.env.LPM_NPM_FIREWALL === 'monitor';
if (monitor && process.env.LPM_TOKEN !== 'fixture-token-not-secret') throw new Error('missing LPM token');
if (!monitor && process.env.LPM_TOKEN !== undefined) throw new Error('token leaked to baseline');
const upToDate = fs.existsSync('node_modules/next/package.json');
const rpcFailed = fs.existsSync(${JSON.stringify(path.join(root, 'fail-firewall'))});
const metadataFile = path.join(process.env.LPM_HOME, 'cache', 'metadata', '0123456789abcdef');
const verdictFile = path.join(process.env.LPM_HOME, 'cache', 'metadata', 'firewall-verdicts', 'fixture.json');
if (fs.existsSync(metadataFile)) {
  const now = Date.now() / 1000;
  const verdicts = fs.existsSync(verdictFile) ? Object.values(JSON.parse(fs.readFileSync(verdictFile, 'utf8')).entries) : [];
  fs.appendFileSync(${JSON.stringify(clockLog)}, JSON.stringify({ home: process.env.LPM_HOME,
    metadata_remaining: fs.statSync(metadataFile).mtimeMs / 1000 - now,
    verdict_remaining: verdicts.length > 0 ? Math.max(...verdicts.map((entry) => entry.expires_at)) - now : null }) + '\\n');
}
for (const target of ['node_modules/next', path.join(process.env.LPM_HOME, 'cache', 'metadata', 'node-versions'), path.join(process.env.LPM_HOME, 'store')]) {
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'entry'), 'fixture');
}
fs.writeFileSync(metadataFile, 'LPM-MD-V9\\n300\\n\\n' + '0'.repeat(32) + '\\n{}');
const expiresAt = Date.now() / 1000 + 300;
fs.utimesSync(metadataFile, expiresAt, expiresAt);
if (monitor && !rpcFailed) {
  fs.mkdirSync(path.dirname(verdictFile), { recursive: true });
  fs.writeFileSync(verdictFile, JSON.stringify({ version: 3, entries: {
    'next@1.0.0': { expires_at: Math.floor(expiresAt), unknown: false, matched: false } } }), { mode: 0o600 });
}
fs.writeFileSync('node_modules/next/package.json', JSON.stringify({ name: 'next', version: '1.0.0' }));
fs.writeFileSync('lpm.lock', 'fixture lock');
console.log(JSON.stringify({ duration_ms: 1, count: 1, up_to_date: upToDate,
  security: upToDate || !monitor ? undefined : { firewall: { enabled: true, mode: process.env.LPM_NPM_FIREWALL,
    checked_count: 1, allow_count: rpcFailed ? 0 : 1, warn_count: 0, block_count: 0, unknown_count: 0,
    rpc_failed: rpcFailed, offline_skipped: false } },
  timing: { resolve_ms: 0, fetch_ms: 0, link_ms: 0 } }));
`, { mode: 0o755 });
  fs.writeFileSync(aube, `#!${process.execPath}
if (process.argv.includes('--version')) {
  require('node:fs').appendFileSync(${JSON.stringify(versionProbeLog)}, JSON.stringify({ manager: 'aube', token_present: process.env.LPM_TOKEN !== undefined }) + '\\n');
  console.log('fake-aube 1.0.0'); process.exit(0);
}
if (process.env.LPM_NPM_FIREWALL !== undefined) throw new Error('LPM override leaked to another manager');
if (process.env.LPM_TOKEN !== undefined) throw new Error('LPM token leaked to another manager');
require('node:fs').appendFileSync(${JSON.stringify(aubeInstallLog)}, 'install\\n');
console.error('ERR_AUBE_TRUST_DOWNGRADE fixture');
process.exit(23);
`, { mode: 0o755 });
  writeJson(bins, { aube });
  const args = [harness, '--samples', '1', '--timing-samples', '1', '--managers', 'lpm,aube',
    '--manager-bins', bins, '--lpm-bin', lpm, '--fixture', fixture, '--output', output,
    '--work-dir', path.join(root, 'work'), '--timeout-ms', '5000', '--lpm-firewall', 'monitor', ...quietMachineArgs];
  const run = (extra = []) => {
    const result = spawnSync(process.execPath, [...args, ...extra], {
      encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH, LPM_TOKEN: 'fixture-token-not-secret' },
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 1, `${result.stdout}\n${result.stderr}`);
    assert.match(result.stdout, /results:/, `failures must not prevent final summaries\n${result.stderr}`);
  };
  run();
  const versionProbes = fs.readFileSync(versionProbeLog, 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(versionProbes.map(probe => probe.manager).sort(), ['aube', 'lpm']);
  assert.ok(versionProbes.every(probe => !probe.token_present), 'version probes must not inherit LPM_TOKEN');
  const rows = readJson('rows.json');
  assert.equal(rows.length, 12);
  assert.equal(rows.filter((row) => row.ok && row.verification.ok).length, 6);
  assert.equal(readJson('plan.json').lpm_firewall_override, 'monitor');
  const plan = readJson('plan.json');
  assert.equal(plan.manager_order, 'shuffle-reverse-pairs-v1');
  assert.equal(plan.load_guard.status, 'allowed');
  assert.match(plan.staging, /settle 0 ms/);
  assert.match(plan.order_seed, /^[0-9a-f]{32}$/);
  assert.ok(fs.readFileSync(path.join(output, 'summary.md'), 'utf8').includes(`seed \`${plan.order_seed}\``));
  assert.ok(rows.filter((row) => row.manager === 'lpm' && !['installed-cache-gone', 'up-to-date'].includes(row.scenario))
    .every((row) => row.firewall.mode === 'monitor'));
  assert.equal(rows.filter((row) => row.phase === 'preparation').length, 5);
  assert.equal(rows.find((row) => row.manager === 'aube' && row.scenario === 'first-install').exit_code, 23);
  const timing = readJson('timing-rows.json');
  assert.equal(timing.length, 6);
  assert.ok(timing.every((row) => row.ok && row.verification.ok));
  assert.match(fs.readFileSync(path.join(output, 'summary.md'), 'utf8'), /0\/1/);
  assert.match(fs.readFileSync(path.join(output, 'summary.md'), 'utf8'), /LPM firewall diagnostics from scored samples/);
  assert.equal(readJson('summary.json').find((row) => row.scenario === 'first-install').managers.lpm.firewall.verdict_samples, 1);
  assert.equal(readJson('summary.json').find((row) => row.scenario === 'up-to-date').managers.lpm.firewall.up_to_date_samples, 1);

  const prefix = rows.slice(0, 5);
  writeJson(path.join(output, 'rows.partial.json'), prefix);
  writeJson(path.join(output, 'timing-rows.partial.json'), timing.slice(0, 1));
  fs.unlinkSync(path.join(output, 'summary.json'));
  run(['--resume']);
  const resumed = readJson('rows.json');
  assert.deepEqual(resumed.slice(0, prefix.length), prefix, 'resume must preserve previous attempts');
  assert.equal(readJson('plan.json').order_seed, plan.order_seed, 'resume must keep the planned order seed');
  assert.equal(resumed.length, 12);
  assert.equal(new Set(resumed.map((row) => `${row.sample}:${row.scenario}:${row.manager}`)).size, 12);
  assert.equal(resumed.filter((row) => row.ok && row.verification.ok).length, 6);
  assert.equal(readJson('timing-rows.json').length, 6);
  assert.deepEqual(readJson('timing-rows.json')[0], timing[0]);
  assert.ok(fs.readdirSync(output).some((name) => /^resume-.*\.json$/.test(name)));

  const combinedOutput = path.join(root, 'combined-results');
  const combinedArgs = ['--managers', 'lpm,lpm-monitor,aube', '--lpm-firewall', 'off', '--output', combinedOutput];
  run(combinedArgs);
  const combinedRead = name => JSON.parse(fs.readFileSync(path.join(combinedOutput, name), 'utf8'));
  const combinedRows = combinedRead('rows.json');
  assert.equal(combinedRows.length, 18);
  for (const manager of ['lpm', 'lpm-monitor']) {
    assert.equal(combinedRows.filter(row => row.manager === manager && row.ok).length, 6);
    assert.equal(combinedRead('timing-rows.json').filter(row => row.manager === manager && row.ok).length, 6);
    assert.equal(combinedRead('timing-summary.json').filter(row => row.manager === manager).length, 6);
  }
  assert.ok(combinedRows.filter(row => row.manager === 'lpm').every(row => row.firewall === undefined));
  assert.ok(combinedRows.filter(row => row.manager === 'lpm-monitor')
    .every(row => row.firewall_validation.ok && row.firewall_validation.status !== 'not-requested'));
  for (const row of combinedRows.filter(row => row.ok)) {
    const command = JSON.parse(fs.readFileSync(path.join(combinedOutput, 'artifacts', row.scenario,
      row.manager, 'sample-1', 'command.json'), 'utf8'));
    assert.equal(command.lpm_firewall_override, row.manager === 'lpm-monitor' ? 'monitor' : 'off');
    assert.ok(command.cwd.includes(`-${row.manager}/project`), 'each entry has its own installed tree and home');
    assert.deepEqual([...row.manager_order_ids].sort(), ['aube', 'lpm', 'lpm-monitor']);
  }
  const combinedPlan = combinedRead('plan.json');
  assert.deepEqual(combinedPlan.manager_info.lpm, combinedPlan.manager_info['lpm-monitor']);
  const combinedPrefix = combinedRows.slice(0, 4);
  writeJson(path.join(combinedOutput, 'rows.partial.json'), combinedPrefix);
  writeJson(path.join(combinedOutput, 'timing-rows.partial.json'), combinedRead('timing-rows.json').slice(0, 3));
  fs.unlinkSync(path.join(combinedOutput, 'summary.json'));
  run([...combinedArgs, '--resume']);
  assert.deepEqual(combinedRead('rows.json').slice(0, combinedPrefix.length), combinedPrefix);
  assert.equal(combinedRead('rows.json').length, 18);
  assert.equal(combinedRead('timing-rows.json').length, 12);
  assert.match(fs.readFileSync(path.join(combinedOutput, 'summary.md'), 'utf8'), /scored samples \(lpm-monitor\)/);

  fs.writeFileSync(path.join(root, 'fail-firewall'), 'fixture');
  const failedOutput = path.join(root, 'failed-firewall-results');
  run(['--output', failedOutput]);
  for (const name of ['rows.json', 'timing-rows.json']) {
    const failed = JSON.parse(fs.readFileSync(path.join(failedOutput, name), 'utf8'))
      .filter((row) => row.manager === 'lpm');
    assert.equal(failed.length, 6);
    assert.ok(failed.every((row) => !row.ok), 'failed firewall requests must never count as successful benchmarks');
    assert.equal(failed.filter((row) => row.phase === 'preparation').length, 5,
      'a failed firewall preparation must block no-op measurements too');
  }
  const failedCombined = path.join(root, 'failed-combined-results');
  run([...combinedArgs, '--output', failedCombined]);
  for (const name of ['rows.json', 'timing-rows.json']) {
    const failed = JSON.parse(fs.readFileSync(path.join(failedCombined, name), 'utf8'));
    assert.ok(failed.filter(row => row.manager === 'lpm').every(row => row.ok));
    assert.ok(failed.filter(row => row.manager === 'lpm-monitor').every(row => !row.ok));
  }
  fs.unlinkSync(path.join(root, 'fail-firewall'));

  // A state the harness can't model for a manager is recorded as unsupported
  // without seeding that manager, and doesn't fail the run.
  const expiredOutput = path.join(root, 'expired-results');
  const aubeInstallsBefore = fs.readFileSync(aubeInstallLog, 'utf8').split('\n').filter(Boolean).length;
  const expiredRun = spawnSync(process.execPath, [...args, '--scenarios', 'expired-metadata-warm',
    '--lpm-firewall', 'off', '--output', expiredOutput, '--work-dir', path.join(root, 'expired-work')], {
    encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH },
  });
  assert.equal(expiredRun.status, 0, `${expiredRun.stdout}\n${expiredRun.stderr}`);
  assert.equal(fs.readFileSync(aubeInstallLog, 'utf8').split('\n').filter(Boolean).length, aubeInstallsBefore,
    'an unsupported manager must not be seeded');
  const expiredRows = JSON.parse(fs.readFileSync(path.join(expiredOutput, 'rows.json'), 'utf8'));
  assert.deepEqual(expiredRows.map((row) => [row.manager, row.phase ?? 'measured']).sort(),
    [['aube', 'unsupported'], ['lpm', 'measured']]);
  assert.equal(expiredRows.find((row) => row.manager === 'lpm').setup.metadata_entries_aged, 1,
    'only the registry metadata file counts, not the node-versions record beside it');
  assert.match(fs.readFileSync(path.join(expiredOutput, 'summary.md'), 'utf8'), /\| aube \| unsupported \|/);

  // What the measured install finds: the stale row moves LPM's metadata expiry
  // and monitor verdicts back by the age, so a minute-old cache is still fresh;
  // the expired row puts both past expiry whatever the age.
  const clockRun = (name, extra) => {
    const result = spawnSync(process.execPath, [...args, '--managers', 'lpm,lpm-monitor', '--lpm-firewall', 'off',
      '--timing-samples', '0', '--output', path.join(root, `${name}-results`), '--work-dir', path.join(root, `${name}-work`),
      ...extra], { encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH, LPM_TOKEN: 'fixture-token-not-secret' } });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
    return JSON.parse(fs.readFileSync(path.join(root, `${name}-results`, 'rows.json'), 'utf8'));
  };
  fs.rmSync(clockLog, { force: true });
  const minuteRows = clockRun('minute-old', ['--scenarios', 'stale-cache-warm,expired-metadata-warm', '--stale-age-secs', '60']);
  for (const row of minuteRows) {
    assert.equal(row.setup.metadata_entries_aged, 1, `${row.scenario} ${row.manager}`);
    assert.equal(row.setup.verdict_entries_aged, row.manager === 'lpm-monitor' ? 1 : 0, `${row.scenario} ${row.manager}`);
  }
  const [staleMinute] = clocksFor('sample-1-stale-cache-warm-lpm-monitor');
  assert.ok(staleMinute.metadata_remaining > 200 && staleMinute.verdict_remaining > 200,
    `a cache written a minute ago keeps its last four minutes: ${JSON.stringify(staleMinute)}`);
  const [expiredMinute] = clocksFor('sample-1-expired-metadata-warm-lpm-monitor');
  assert.ok(expiredMinute.metadata_remaining <= -60 && expiredMinute.verdict_remaining <= -60,
    `the expired row expires metadata and verdicts even with a short age: ${JSON.stringify(expiredMinute)}`);
  fs.rmSync(clockLog);
  clockRun('two-hours-old', ['--scenarios', 'stale-cache-warm']);
  const [staleHours] = clocksFor('sample-1-stale-cache-warm-lpm-monitor');
  assert.ok(staleHours.metadata_remaining < -6000 && staleHours.verdict_remaining < -6000,
    `a cache written two hours ago has expired: ${JSON.stringify(staleHours)}`);

  // The load guard waits only for a run that passed its other checks. On any
  // machine with a load at all, these runs would otherwise wait 30 s first.
  const busyGuard = ['--max-load', '0.0001', '--load-wait-secs', '30'];
  const guardBase = args.filter((arg) => arg !== '--allow-loaded');
  const missingFixture = spawnSync(process.execPath, [...guardBase, ...busyGuard, '--fixture', path.join(root, 'no-fixture'),
    '--output', path.join(root, 'no-fixture-results')], { encoding: 'utf8', timeout: 20_000, env: { PATH: process.env.PATH } });
  assert.equal(missingFixture.error, undefined, 'a missing fixture is reported before the load guard waits');
  assert.match(missingFixture.stderr, /fixture package\.json missing/);
  fs.rmSync(path.join(combinedOutput, 'summary.json'));
  const changedResume = spawnSync(process.execPath, [...guardBase, ...combinedArgs, ...busyGuard, '--resume', '--samples', '2'],
    { encoding: 'utf8', timeout: 20_000, env: { PATH: process.env.PATH } });
  assert.equal(changedResume.error, undefined, 'a refused resume is reported before the load guard waits');
  assert.match(changedResume.stderr, /resume changed samples/);

  // A filesystem sync that fails blocks the sample instead of measuring it.
  if (process.platform !== 'win32') {
    const failingSyncBin = path.join(root, 'failing-sync-bin');
    fs.mkdirSync(failingSyncBin);
    fs.writeFileSync(path.join(failingSyncBin, 'sync'), '#!/bin/sh\necho "sync: I/O error" >&2\nexit 1\n', { mode: 0o755 });
    const failedSync = spawnSync(process.execPath, [...args, '--managers', 'lpm', '--scenarios', 'first-install',
      '--lpm-firewall', 'off', '--timing-samples', '0', '--output', path.join(root, 'failed-sync-results'),
      '--work-dir', path.join(root, 'failed-sync-work')],
    { encoding: 'utf8', timeout: 30_000, env: { PATH: `${failingSyncBin}${path.delimiter}${process.env.PATH}` } });
    assert.equal(failedSync.status, 1, `${failedSync.stdout}\n${failedSync.stderr}`);
    const [syncRow] = JSON.parse(fs.readFileSync(path.join(root, 'failed-sync-results', 'rows.json'), 'utf8'));
    assert.equal(syncRow.phase, 'preparation');
    assert.match(syncRow.error, /filesystem sync before measuring failed: sync exited with 1: sync: I\/O error/);
    assert.equal(syncRow.wall_ms, null);
  }

  // A manager with no cell to measure doesn't need release-age support.
  const cacheOnly = spawnSync(process.execPath, [...args, '--scenarios', 'stale-cache-warm', '--min-release-age', '7d',
    '--lpm-firewall', 'off', '--timing-samples', '0', '--output', path.join(root, 'cache-only-results'),
    '--work-dir', path.join(root, 'cache-only-work')], { encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH } });
  assert.equal(cacheOnly.status, 0, `${cacheOnly.stdout}\n${cacheOnly.stderr}`);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(root, 'cache-only-results', 'rows.json'), 'utf8'))
    .map((row) => [row.manager, row.phase ?? 'measured']).sort(), [['aube', 'unsupported'], ['lpm', 'measured']]);

  // End-to-end integration test for workspace/monorepo staging, --min-release-age,
  // stale-cache-warm, fixture-agnostic verification, and node_modules entry counting.
  const monoFixture = path.join(root, 'mono-fixture');
  const monoOutput = path.join(root, 'mono-results');
  const monoLpm = path.join(root, 'fake-mono-lpm.cjs');
  const monoBun = path.join(root, 'fake-mono-bun.cjs');
  const monoPnpm = path.join(root, 'fake-mono-pnpm.cjs');
  const monoBins = path.join(root, 'mono-bins.json');
  const sharedStoreTarget = path.join(root, 'shared-store-storybook');

  fs.mkdirSync(path.join(monoFixture, 'apps', 'web'), { recursive: true });
  fs.mkdirSync(path.join(monoFixture, 'node_modules', 'should-not-copy'), { recursive: true });
  fs.mkdirSync(path.join(sharedStoreTarget, 'dist'), { recursive: true });
  writeJson(path.join(sharedStoreTarget, 'package.json'), { name: 'storybook', version: '8.2.0', main: 'dist/index.js' });
  fs.writeFileSync(path.join(sharedStoreTarget, 'dist', 'index.js'), 'module.exports = {};\n');
  writeJson(path.join(monoFixture, 'package.json'), {
    name: 'mono-bench',
    private: true,
    scripts: { build: 'echo ok', postinstall: 'exit 99' },
    devDependencies: { storybook: '^8.2.0' },
  });
  fs.writeFileSync(path.join(monoFixture, 'pnpm-workspace.yaml'), 'packages:\n  - apps/*\n');
  fs.writeFileSync(path.join(monoFixture, 'pnpm-lock.yaml'), 'stale-lock\n');
  writeJson(path.join(monoFixture, 'apps', 'web', 'package.json'), {
    name: '@mono/web',
    version: '1.0.0',
    dependencies: { react: '^19.0.0' },
  });

  fs.writeFileSync(monoLpm, `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
if (process.argv.includes('--version')) { console.log('fake-lpm 1.0.0'); process.exit(0); }
if (!process.argv.includes('--policy=deny')) throw new Error('missing --policy=deny');
if (!process.argv.includes('--min-release-age=7d')) throw new Error('missing --min-release-age=7d');
const cfg = fs.readFileSync(path.join(process.env.LPM_HOME, 'config.toml'), 'utf8');
if (!cfg.includes('release-age-policy = "strict"')) throw new Error('missing strict policy in config.toml');
const rootPkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
if (rootPkg.scripts && rootPkg.scripts.postinstall) throw new Error('root postinstall was not stripped');
if (!fs.existsSync('pnpm-workspace.yaml')) throw new Error('workspace config not staged');
if (fs.existsSync('node_modules/should-not-copy')) throw new Error('fixture node_modules leaked');
const upToDate = fs.existsSync('node_modules/storybook/package.json') && fs.existsSync('apps/web/node_modules/react/package.json');
fs.mkdirSync('node_modules', { recursive: true });
if (!fs.existsSync('node_modules/storybook')) {
  fs.symlinkSync(${JSON.stringify(sharedStoreTarget)}, 'node_modules/storybook');
}
fs.mkdirSync('apps/web/node_modules/react', { recursive: true });
fs.writeFileSync('apps/web/node_modules/react/package.json', JSON.stringify({ name: 'react', version: '19.1.0', main: 'index.js' }));
fs.writeFileSync('apps/web/node_modules/react/index.js', 'module.exports = {};\\n');
for (const target of [path.join(process.env.LPM_HOME, 'cache', 'metadata'), path.join(process.env.LPM_HOME, 'store')]) {
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'entry'), 'fixture');
}
const metadataFile = path.join(process.env.LPM_HOME, 'cache', 'metadata', '0123456789abcdef');
fs.writeFileSync(metadataFile, 'LPM-MD-V9\\n300\\n\\n' + '0'.repeat(32) + '\\n{}');
fs.utimesSync(metadataFile, Date.now() / 1000 + 300, Date.now() / 1000 + 300);
fs.writeFileSync('lpm.lock', 'fixture lock');
console.log(JSON.stringify({ duration_ms: 2, count: 2, up_to_date: upToDate, timing: { resolve_ms: 1, fetch_ms: 0, link_ms: 1 } }));
`, { mode: 0o755 });

  fs.writeFileSync(monoBun, `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
if (process.argv.includes('--version')) { console.log('fake-bun 1.0.0'); process.exit(0); }
if (!process.argv.includes('--minimum-release-age=604800')) throw new Error('missing bun release-age seconds');
fs.mkdirSync('node_modules/storybook', { recursive: true });
fs.writeFileSync('node_modules/storybook/package.json', JSON.stringify({ name: 'storybook', version: '8.2.0', main: 'index.js' }));
fs.writeFileSync('node_modules/storybook/index.js', 'module.exports = {};\\n');
fs.mkdirSync('node_modules/react', { recursive: true });
fs.writeFileSync('node_modules/react/package.json', JSON.stringify({ name: 'react', version: '19.1.0', main: 'index.js' }));
fs.writeFileSync('node_modules/react/index.js', 'module.exports = {};\\n');
const manifest = path.join(process.env.BUN_INSTALL_CACHE_DIR, 'react.npm');
if (fs.existsSync(manifest)) {
  fs.appendFileSync(${JSON.stringify(clockLog)}, JSON.stringify({ home: process.env.HOME,
    manifest_remaining: fs.readFileSync(manifest).readUInt32LE(96) - Date.now() / 1000 }) + '\\n');
}
fs.mkdirSync(process.env.BUN_INSTALL_CACHE_DIR, { recursive: true });
const head = Buffer.concat([Buffer.from(${JSON.stringify(REAL_BUN_MANIFEST_HEAD)}, 'hex'), Buffer.alloc(256)]);
head.writeUInt32LE(Math.floor(Date.now() / 1000) + 300, 96);
fs.writeFileSync(manifest, head);
fs.writeFileSync('bun.lock', 'fixture lock');
`, { mode: 0o755 });

  fs.writeFileSync(monoPnpm, `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
if (process.argv.includes('--version')) { console.log('fake-pnpm 1.0.0'); process.exit(0); }
if (!process.argv.includes('--config.minimum-release-age=10080')) throw new Error('missing pnpm release-age minutes');
const storeIdx = process.argv.indexOf('--store-dir');
const storeDir = process.argv[storeIdx + 1];
fs.mkdirSync(storeDir, { recursive: true });
fs.writeFileSync(path.join(storeDir, 'meta'), 'cached');
const mirror = path.join(process.env.XDG_CACHE_HOME, 'pnpm', 'v12', 'metadata', 'https%3A+registry.npmjs.org', 'react.jsonl');
fs.mkdirSync(path.dirname(mirror), { recursive: true });
fs.writeFileSync(mirror, 'pnpm-meta-v1 2 2\\n{}{}');
fs.mkdirSync('node_modules/storybook', { recursive: true });
fs.writeFileSync('node_modules/storybook/package.json', JSON.stringify({ name: 'storybook', version: '8.2.0', main: 'index.js' }));
fs.writeFileSync('node_modules/storybook/index.js', 'module.exports = {};\\n');
fs.mkdirSync('apps/web/node_modules/react', { recursive: true });
fs.writeFileSync('apps/web/node_modules/react/package.json', JSON.stringify({ name: 'react', version: '19.1.0', main: 'index.js' }));
fs.writeFileSync('apps/web/node_modules/react/index.js', 'module.exports = {};\\n');
fs.writeFileSync('pnpm-lock.yaml', 'fixture lock');
`, { mode: 0o755 });

  writeJson(monoBins, { bun: monoBun, pnpm: monoPnpm });
  const monoRun = spawnSync(process.execPath, [
    harness,
    '--samples', '1',
    '--timing-samples', '0',
    '--managers', 'lpm,bun,pnpm',
    '--manager-bins', monoBins,
    '--lpm-bin', monoLpm,
    '--fixture', monoFixture,
    '--scenarios', 'first-install,stale-cache-warm,up-to-date',
    '--min-release-age', '7d',
    '--output', monoOutput,
    '--work-dir', path.join(root, 'mono-work'),
    '--timeout-ms', '5000',
    ...quietMachineArgs,
  ], { encoding: 'utf8', timeout: 30_000, env: { PATH: process.env.PATH } });
  assert.equal(monoRun.error, undefined);
  assert.equal(monoRun.status, 0, `${monoRun.stdout}\n${monoRun.stderr}`);

  const monoPlan = JSON.parse(fs.readFileSync(path.join(monoOutput, 'plan.json'), 'utf8'));
  assert.equal(monoPlan.min_release_age.raw, '7d');
  assert.equal(monoPlan.lpm_release_age_policy, 'strict');
  assert.equal(monoPlan.stale_age_secs, 7200);
  assert.deepEqual(monoPlan.fixture.workspace_packages, ['apps/web']);
  assert.deepEqual(monoPlan.fixture.stripped_project_scripts, ['package.json:postinstall']);
  assert.equal(monoPlan.scenarios.length, 3);

  const monoRows = JSON.parse(fs.readFileSync(path.join(monoOutput, 'rows.json'), 'utf8'));
  assert.equal(monoRows.length, 9);
  assert.ok(monoRows.every((row) => row.ok && row.verification.ok));
  assert.ok(monoRows.filter((row) => row.scenario === 'stale-cache-warm').every((row) => row.setup.metadata_entries_aged === 1));
  const [staleBun] = clocksFor('sample-1-stale-cache-warm-bun');
  assert.ok(staleBun.manifest_remaining < -6000,
    `the stale row moves the expiry inside Bun's manifests back too: ${JSON.stringify(staleBun)}`);
  const lpmMonoRow = monoRows.find((row) => row.manager === 'lpm' && row.scenario === 'first-install');
  assert.equal(lpmMonoRow.node_modules_stats.symlinks, 1);
  assert.equal(lpmMonoRow.node_modules_stats.total_entries, 4);
  assert.equal(lpmMonoRow.verification.direct_dependency_count, 2);
  assert.equal(lpmMonoRow.verification.workspace_member_count, 1);

  const monoSummary = JSON.parse(fs.readFileSync(path.join(monoOutput, 'summary.json'), 'utf8'));
  assert.equal(monoSummary.find((row) => row.scenario === 'first-install').managers.lpm.node_modules_entries.median, 4);
  const monoMd = fs.readFileSync(path.join(monoOutput, 'summary.md'), 'utf8');
  assert.match(monoMd, /Min release age: 7d \(604800s; LPM policy: strict\)/);
  assert.match(monoMd, /node_modules entries \(median\)/);
  assert.match(monoMd, /Workspace packages: 1 \(apps\/web\)/);

  // Verify unsupported managers fail fast under --min-release-age.
  const badMra = spawnSync(process.execPath, [
    harness,
    '--samples', '1',
    '--managers', 'lpm,vlt',
    '--lpm-bin', monoLpm,
    '--fixture', monoFixture,
    '--min-release-age', '7d',
    '--output', path.join(root, 'bad-mra'),
    ...quietMachineArgs,
  ], { encoding: 'utf8', timeout: 10_000, env: { PATH: process.env.PATH } });
  assert.notEqual(badMra.status, 0);
  assert.match(badMra.stderr, /--min-release-age is not supported for: vlt/);
  assert.equal(fs.existsSync(path.join(root, 'bad-mra')), false, 'a rejected run must not start');

  console.log('blocked-preparation, resume, unsupported-state, monorepo, min-release-age, and stale-cache integration tests passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
