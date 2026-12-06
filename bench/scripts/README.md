# Install benchmark scripts

## Dev-command comparison

`run-dev-command-suite.mjs` measures six installed-project commands on macOS and Linux.
It supports LPM, Bun, pnpm, npm, Aube, Nub, Deno, vlt, UPM, Yarn 6, and Vite+.
This suite does not measure installation.

The six workloads are:

1. A package script that runs `echo hi`.
2. A package script that starts Node and writes one line.
3. The local `esbuild --version` command.
4. A generated 10-module TSX app with a warm transform cache.
5. A lint check of 20 generated JavaScript files.
6. A format check of those files in the formatter's default style.

The default run has 10 samples after two warmups for each command.
Commands run sequentially. The manager order rotates and reverses between rounds.
Wall time includes process startup and output capture, but excludes fixture checks and log writes.
Failed commands never contribute successful samples.
On macOS, one separate diagnostic records maximum process RSS for each command.
This RSS value is not a median or the combined memory of the process tree.

Create a JSON file with absolute executable paths. Use these keys:

```json
{
  "lpm": "/absolute/path/to/lpm-rs",
  "bun": "/absolute/path/to/bun",
  "pnpm": "/absolute/path/to/pnpm",
  "npm": "/absolute/path/to/npm",
  "aube": "/absolute/path/to/aube",
  "nub": "/absolute/path/to/nub",
  "deno": "/absolute/path/to/deno",
  "vlt": "/absolute/path/to/vlt",
  "upm": "/absolute/path/to/upm",
  "yarn": "/absolute/path/to/yarn-bin",
  "vite": "/absolute/path/to/vp"
}
```

Run the harness tests:

```bash
node --test bench/scripts/test-dev-command-suite.mjs
```

Prepare a new results directory:

```bash
node bench/scripts/run-dev-command-suite.mjs \
  --bins /absolute/path/to/manager-bins.json \
  --out /absolute/path/to/new-dev-results \
  --prepare
```

After preparation, stop other CPU-intensive work. Then run the measurements:

```bash
node bench/scripts/run-dev-command-suite.mjs \
  --out /absolute/path/to/new-dev-results \
  --run --rounds 10 --warmups 2
```

Use `--managers lpm,bun,npm` during preparation for a smaller comparison.
The npm executable remains required because setup uses `npm pack` for the local JSX runtime fixture.
The harness does not build LPM or install the manager executables.

Each manager gets a separate project, HOME, cache, and temporary directory.
The harness does not copy authentication from the caller's environment.
Preparation requires network access and installs pinned tools outside the measured interval.
It approves only esbuild for pnpm builds and runs the pinned esbuild postinstall during setup.
This step prepares the native executable for the local-bin row.
vlt receives an explicit npm registry configuration.
Deno uses npm-prepared dependencies with manual node_modules resolution.
Vite+ also uses npm-prepared dependencies. Other managers prepare their own projects.
Yarn keeps its default linker.

LPM, Bun, Nub, and Deno use their native TSX paths.
Other managers launch local `tsx`. The npm row includes `npm exec` overhead, unlike the historical direct-`tsx` comparison.
LPM uses managed Oxlint and Biome. Deno uses its own lint and format commands.
Vite+ uses its bundled Oxlint and Oxfmt. Other managers launch local Oxlint and Biome.
These rows compare product workflows, not identical engines in every column.
Vite+ task-result caching is disabled so every sample executes the task.
All format samples are check-only and must leave source files unchanged.
Preflight inserts invalid files to confirm that lint and format commands inspect the fixture.

The results directory contains:

- `plan.json`: versions, binary hashes, commands, setup status, and fixture hashes.
- `fixtures/`: source and configuration snapshots for each manager.
- `logs/`: setup, preflight, canary, and tool-version logs.
- `run-*/results.json`: all samples, medians, p95 values, and RSS diagnostics.
- `run-*/samples.jsonl`: incremental results, including interrupted runs.
- `run-*/logs/`: raw output from each command.
- `run-*/SUMMARY.md`: the median table.
- `work/`: installed projects and caches for another warm run.

The harness refuses to overwrite an existing preparation directory.
Each `--run` creates a separate results directory.
Keep `work/` and its temporary-directory symlinks for warm repeats.
Exclude `work/` from a share bundle. It contains large dependency trees and caches.
The harness also retains short `/tmp/lpm-dev-*` directories for TSX IPC sockets and transform caches.
These paths avoid the macOS Unix-domain socket length limit.

## Ecosystem correction verification

`run-ecosystem-correction.mjs` checks importer-scoped lock graphs and LPM's
direct installed layout across pinned popular pnpm workspaces. It compares exact
package identities, dependency edges, resolved peer contexts, sources,
integrities, platform constraints, optional reachability, and workspace links.
It also runs LPM frozen, up-to-date, and offline-rebuild replay gates. Generated
JSON contains every discrepancy; Markdown limits the table to the first 100.

The graph-parity cell uses a strict one-day minimum release age for both managers,
including transitive packages. LPM's first solve records a fixed cutoff for that
project, and every replay and fresh-concurrency solve increases the duration to
preserve the same cutoff. This prevents a package maturing during a long matrix
from being misreported as scheduler nondeterminism without weakening the policy.
Before making either temporary manager copy, the harness removes install-time
lifecycle phases from valid workspace `package.json` files and records every
removed phase in the project result. This prevents package-manager guards and
build hooks from changing a graph-only run. pnpm receives
`minimumReleaseAge=1440`; LPM keeps its production 24-hour duration and receives
`release-age-policy = "strict"` through its isolated benchmark config.
Repository-specific exclusion syntax is reported rather than bypassing LPM's
cooldown-approval gate.
Known pnpm compatibility-database mutations are accepted only when the pinned
project record names the exact selector, injected fields, database package
version, and source commit. They remain visible as compatibility advisories;
all other dependency-edge differences remain correction errors. Generated
reference and initial LPM lockfiles are retained with the report. Unless
`--keep-workspaces` is set, materialized layouts and project copies are removed
as soon as their evidence has been normalized so large workspaces do not make a
multi-project run consume unbounded temporary disk space.

```bash
cargo build --release --locked -p lpm-cli --bin lpm-rs
cargo build --release --locked -p lpm-ecosystem-verifier \
  --bin lpm-ecosystem-verifier
node bench/scripts/run-ecosystem-correction.mjs --self-test
node bench/scripts/run-ecosystem-correction.mjs \
  --projects vite,vue,n8n \
  --determinism-runs 1
```

Use `--determinism-runs 3` for the full fresh-state
auto/concurrency-1/concurrency-3 lockfile-byte gate after the initial pilot has
no blocking parser or install failure. Every run count also includes a separate
fresh-project solve over the initial run's warm metadata cache, reported apart
from scheduling parity. The cache-warm solve runs first so its initial store can
be released before fresh-state scheduling checks; unless `--keep-workspaces` is
set, each completed fresh workspace and isolated store is then removed before
the next one starts. Pass `--materialize-reference` to build pnpm's
`node_modules` and run the same direct-layout gate on the reference side; by
default pnpm performs a fresh lockfile-only solve to avoid duplicating a large
reference layout. If a pinned project has version-specific patches that are
expected to become inactive during that fresh solve, its project record pins
the exact allowed set. The harness enables pnpm's unused-patch allowance only
for that project, verifies the reported set exactly, and records it in the
result; every unlisted unused patch remains a hard failure. LPM's unsupported
pnpm patch entries stay visible in compatibility output, and no LPM patch or
security policy is relaxed. A reference fresh solve stopped by pnpm's
trust-downgrade policy is recorded as a non-passing `policy_block`, with the
exact package and version. The harness does not weaken either manager's
security policy to force a graph comparison.
Artifacts default to a unique directory under `/tmp`; no benchmark
numbers are written to README or rust-client-docs.

## Recursive workspace install

`recursive-workspace-install-benchmark.mjs` compares one up-to-date root
workspace install across lpm, Bun, pnpm, and npm. Each manager receives an
isolated fixture, HOME, cache, and store. The default fixture has 240
independent, dependency-free members, so the benchmark isolates process
startup, workspace discovery, lockfile validation, and install dispatch
without registry or download variance. Samples run round-robin with a rotating
first manager. LPM, Bun, and npm use the package.json workspace declaration;
the pnpm fixture additionally includes its required `pnpm-workspace.yaml`.

Build lpm and validate the harness before measuring:

```bash
cargo build --release --locked -p lpm-cli --bin lpm-rs
node bench/scripts/recursive-workspace-install-benchmark.mjs --self-test
```

Run the four-manager comparison:

```bash
node bench/scripts/recursive-workspace-install-benchmark.mjs \
  --members 240 \
  --samples 20 \
  --managers lpm,bun,pnpm,npm
```

The harness writes `plan.json`, raw `rows.json`, `summary.json`, and
`summary.md` to a unique directory under `/tmp` by default. Use `--output` to
select another artifact directory, `--warmups` to override the three warmup
rounds, or the manager-specific `--*-bin` options to pin exact binaries.

## Native lifecycle-build cache

Build the release CLI, then compare strict cache misses, local artifact hits,
and CI-like stable-path checkout recreation against sharp's NativeToolchain
cache path. Every measured scenario uses the same strict sandbox, so cache-hit
timings include host compiler, SDK, package database, and pkg-config
fingerprinting:

```bash
cargo build --release --locked -p lpm-cli --bin lpm-rs
node bench/scripts/native-build-cache-benchmark.mjs --self-test
node bench/scripts/native-build-cache-benchmark.mjs --samples 10
```

The harness writes raw rows plus JSON and Markdown summaries under
`bench/perf-results/native-build-cache-<timestamp>/`.

## T3 six-state install benchmark

`run-t3-install-six-states.mjs` compares LPM with selected reference package
managers against single-package or workspace/monorepo fixtures. By default it
uses the tracked T3-stack manifest from the install benchmark in Bun, and
supports `--fixture <dir>` for peer-heavy (e.g., Storybook) or monorepo
(e.g., `create-t3-turbo`) repositories. The default manager set remains `lpm,bun`.
The supported managers are LPM, Bun, pnpm, npm, Aube, Nub, Deno, vlt, UPM, and Yarn.
Each state that needs preparation requires a successful preparation install.
Policy failures remain visible and do not stop the other managers.

**Linux benchmark setup note:** Never place `--work-dir`, `--output`, or `TMPDIR`
on a host-shared VM mount (such as macOS OrbStack/Docker `/Users/...` VirtioFS
or FUSE bind mounts). VirtioFS crosses the guest-kernel ↔ host boundary on every
syscall (`open`, `stat`, `lstat`, `symlink`, `flock`, `readdir`), adding 5×–20×
artificial latency and skewing manager rankings asymmetrically. Always run
against a native Linux filesystem inside the VM or Linux host (`/tmp`, `/var/tmp`,
or a dedicated `ext4`/`btrfs`/`xfs` volume), and install GNU `/usr/bin/time`
(`apt-get install -y time`) so Linux Peak RSS is recorded. The harness records
`work_filesystem` in `plan.json` and warns when Linux runs on a host-shared mount.

By default the harness measures six states (pass `--scenarios all` to include
`stale-cache-warm` and `expired-metadata-warm`, or `--scenarios <list>` to
select a subset):

| State | Lockfile | Dependency cache | `node_modules` |
| --- | --- | --- | --- |
| `first-install` | No | Cold | No |
| `fresh-checkout-warm-cache` | No | Warm | No |
| `stale-cache-warm` *(opt-in)* | No | Warm, written two hours ago by each manager's own clocks (`--stale-age-secs`) | No |
| `expired-metadata-warm` *(opt-in)* | No | Warm store, registry metadata expired by each manager's own clock | No |
| `ci-cold-cache` | Yes | Cold | No |
| `ci-warm-cache` | Yes | Warm | No |
| `installed-cache-gone` | Yes | Cold | Yes |
| `up-to-date` | Yes | Warm | Yes |

The harness prepares each state outside the measured interval. It recursively
stages the fixture (excluding any pre-existing `node_modules`, `.git`, `.lpm`,
`.yarn`, `.pnpm-store`, and root lockfiles) and cleans root plus all workspace
member `node_modules` between states. It makes sure that each prepared state
has the required files before the install starts.

LPM V2 project links point into `LPM_HOME/store`. Thus, `installed-cache-gone`
removes `LPM_HOME/cache` but keeps `LPM_HOME/store`.

`stale-cache-warm` moves every cache timestamp back by `--stale-age-secs`
(default 2 hours), as if the cache had been written that long ago. That covers
file times and the clocks managers keep inside their files:

- LPM: metadata file times (the expiry instant), monitor verdict expiries, and
  the use time of each store link entry (`.lpm-link-meta.json`), which LPM
  re-dates once it is ten minutes old. The rest of its store holds no clock and
  keeps its times.
- Bun: the expiry field inside each manifest.
- pnpm: the times of its metadata mirrors.
- npm: the response time in each cacache index entry, with the response's
  `Date` and `Expires`, so its freshness lifetime stays the same.

Each manager then applies its own freshness rules, so the row shows what users
get after that long. A cache a minute old (`--stale-age-secs 60`) is still fresh
where a manager's metadata lasts five minutes.

`expired-metadata-warm` expires registry metadata by the clock each manager
reads, so the row compares revalidation rather than cache policy. Package
tarballs and the store stay warm.

- LPM: metadata file times (the expiry instant) and monitor verdict expiries,
  each at least `--stale-age-secs` in the past. Under `--min-release-age`,
  metadata goes back a further safety margin (the earlier of the cooldown and
  24 hours), so the row stays expired if LPM counts metadata younger than both
  as fresh under a release age.
- Bun: the expiry field inside each manifest, for the cache formats whose layout
  the harness knows (v0.0.7 and v0.0.8); another format stops preparation.
- pnpm: the times of its metadata mirrors (`metadata`, `metadata-pnpr`,
  `metadata-full`, `metadata-full-filtered`), dated 1970. pnpm reuses a mirror
  written after its release-age cutoff, which the fixture's own
  `minimumReleaseAge` or `referenceTime` can move; a mirror that old is behind
  any of them. Release records (`metadata-pnpr-records`) have no expiry and keep
  their times.
- npm: the response time of each cached registry document, past its freshness
  lifetime as npm computes it (`max-age`, else `Expires`, else a tenth of the
  time since `Last-Modified`, plus any `stale-while-revalidate`).

pnpm and Bun can still take an exact version from expired metadata that holds
it; a real expired cache allows the same, so the row keeps it.

Only registry metadata the manager can read counts: LPM files with a complete
header in a format it knows (`LPM-MD-V9`) and a payload, Bun manifests at least
as long as their fixed part, pnpm `.jsonl` mirrors that start with its format
id (not the `.tmp` files it writes them through), and npm JSON responses whose
content cacache still holds.

The harness doesn't model the other managers' clocks, so both rows record them
as `unsupported` without seeding them; unsupported cells don't fail the run. A
state whose preparation finds nothing to age or expire, or a cache file it
can't retime, is recorded as blocked instead of measuring a warm cache. After each install (outside the timed
interval), the harness verifies direct dependencies across root and workspace members, runs a
Node `createRequire` resolution check (configurable via `--verify-module`),
and walks root + member `node_modules` with `lstat` (without following symlinks)
to record `node_modules` entry and symlink counts.
pnpm metadata and content caches are cleared together.
Nub runtime files and UPM compile caches remain separate from dependency caches.

Release-age and security settings retain their product defaults unless an explicit option overrides them:
- Pass `--min-release-age <dur>` (e.g., `12h`, `1d`, `7d`) to apply an explicit
  minimum release-age cooldown across supported managers (`lpm`, `lpm-monitor`,
  `bun`, `pnpm`, `npm`, `nub`, `deno`, `upm`, `yarn`). pnpm, Yarn, and Deno take
  whole minutes and UPM whole days; npm gets fractional days and Nub seconds.
  The harness refuses to start when the selected npm doesn't know
  `min-release-age`, since npm would warn and install without the cooldown
  (newer releases refuse the flag instead). It passes the flag to an offline
  dry run in an empty project with empty user and global configs; a config
  file can't make a flag npm doesn't know acceptable.
  By default `--lpm-release-age-policy` is set to
  `strict` (written to `$LPM_HOME/config.toml`) whenever `--min-release-age`
  is active so LPM matches Bun/pnpm's direct+transitive scope; pass
  `--lpm-release-age-policy direct` to measure LPM's direct-only policy instead.
- Lifecycle scripts are disabled for every manager (`--policy=deny` for LPM,
  `--ignore-scripts` / `YARN_ENABLE_SCRIPTS=false` for reference managers, and
  project install lifecycle scripts such as root `postinstall` are stripped from
  staged manifests unless `--keep-project-scripts` is passed).
- Pass `--lpm-no-engine-strict` when benchmarking fixtures whose `engines.node`
  constraint does not match the host Node version. It makes engine checks
  warning-only for LPM (`--no-engine-strict`), pnpm (`engine-strict=false`), and
  npm (`npm_config_engine_strict=false`).
- pnpm runs with `manage-package-manager-versions=false`, so the selected pnpm
  binary is the one measured even when a fixture's `packageManager` names
  another version.
- Every manager gets an empty user and global npmrc in its isolated home, so
  the host's npm configuration reaches none of them (npm, LPM and pnpm read
  one). npm still reads the npmrc shipped inside its own installation.
Yarn uses the `node-modules` linker. Deno creates local `node_modules`.
vlt uses the public npm registry. npm retains its default audit behavior.
Different defaults can produce different dependency graphs, even with the same fixture.

Each manager comparison group is adjacent. Each odd sample runs its managers
in a random order, and the following even sample runs them in reverse. No
manager consistently runs right after another manager has warmed shared
upstream caches, and with an even sample count every manager runs before each
other manager equally often. The order derives from a seed that `plan.json`
records as `order_seed`. Pass `--order-seed` to reproduce an order; `--resume`
reuses the recorded seed. State order rotates by sample.
The reference managers expose network noise.
Scored wall-time and RSS samples do not enable LPM timing detail. After the
scored groups, the harness runs separate LPM-only `--json --timing`
diagnostics with `LPM_TIMING_DETAIL=trace`. Use `--timing-samples` to set their
count.

Each manager's state is staged right before its measured install and removed
after it. Between preparation and the install, the harness syncs the filesystem
and pauses for `--settle-ms` (default 500), so the seed's writeback and the
previous removal stay out of the measured window. A sync that fails or times
out blocks that sample. Windows has no `sync` command, so there the harness
only pauses. `plan.json` records this as `staging`. Results from harness
versions that staged every manager first aren't directly comparable.

After its other start-up checks, including whether `--resume` can continue
the run, the harness waits up to `--load-wait-secs`
(default 180) for the 1-minute load average to fall to `--max-load` (default
15% of logical CPUs, at least 1), and refuses to start if it doesn't.
`--allow-loaded` skips the wait. Windows has no load average, so the guard records it as unavailable
there. `plan.json` records the guard's result, and each scored row records the
load average just before its install.

Build the release CLI:

```bash
cargo build --release --locked -p lpm-cli --bin lpm-rs
```

Run the harness self-test:

```bash
node bench/scripts/run-t3-install-six-states.mjs --self-test
node bench/scripts/test-t3-install-six-states.mjs
```

Run ten samples for each manager and state:

```bash
node bench/scripts/run-t3-install-six-states.mjs --samples 10 --timing-samples 3
```

Run the same six states across LPM, Bun, pnpm, and npm:

```bash
node bench/scripts/run-t3-install-six-states.mjs \
  --samples 10 \
  --timing-samples 3 \
  --managers lpm,bun,pnpm,npm
```

Run LPM alone with the firewall in monitor mode:

```bash
node bench/scripts/run-t3-install-six-states.mjs \
  --samples 10 \
  --timing-samples 3 \
  --managers lpm \
  --lpm-firewall monitor \
  --lpm-bin /path/to/lpm-rs \
  --output /path/to/new-results \
  --work-dir /path/to/new-work-directory
```

Compare both LPM modes and the reference managers in one run:

```bash
node bench/scripts/run-t3-install-six-states.mjs \
  --samples 10 \
  --timing-samples 3 \
  --managers lpm,lpm-monitor,bun,pnpm,npm \
  --lpm-firewall off \
  --lpm-bin /path/to/lpm-rs \
  --output /path/to/new-results \
  --work-dir /path/to/new-work-directory
```

The `lpm-monitor` entry always uses monitor mode, regardless of `--lpm-firewall`.
Both LPM entries use the same executable, with separate projects, homes, caches, and stores.
Each entry has separate scored rows and timing diagnostics.
Timing artifacts include the manager name in their path, and timing summaries include a `manager` field.

The `--lpm-firewall` option accepts `off`, `monitor`, or `enforce`.
Monitor and enforce modes require authentication.
Supply a temporary read-only token through `LPM_TOKEN` in the process environment.
The harness passes this token only to LPM install commands with explicit monitor or enforce mode.
Baseline installs, reference managers, version probes, and helper commands do not receive it.
Do not put a token in command arguments or result files.
The harness isolates `HOME`, so it does not use your normal file-based login state.
Revoke the temporary token after the benchmark.

Explicit monitor and enforce runs require successful firewall requests and complete verdict counts.
Failed or skipped requests do not contribute to the benchmark statistics, even if the install exits successfully.
This requirement also applies to preparation installs and timing diagnostics.
Up-to-date installs can omit new verdicts only after successful firewall-enabled preparation.
Raw rows include the firewall report and its validation result.

To use isolated tool versions, create a JSON object that maps manager names to executable paths.
Pass this file with `--manager-bins /path/to/manager-bins.json`.
For Yarn 6, use the native `yarn-bin` executable to exclude version-manager downloads.
Use `--lpm-bin` separately for the LPM executable.

The result directory contains scored rows, separate timing rows, each install
output, generated lockfiles, and JSON and Markdown summaries.
Use `--work-dir` for temporary install trees when the results directory is persistent or indexed.
The harness also saves its source, the fixture, binary hashes, and the run plan.
It saves partial results after each measured install.
If a run stops, repeat the same command with `--resume` to retain completed measurements.
Resume rejects changed versions, binary hashes, fixtures, settings, or work-directory paths.
It saves each resumed harness and plan without replacing the original snapshots.
Failed preparation attempts keep their logs. After three failed attempts, a manager receives a blocked row.
The other managers continue. Blocked rows do not contribute to successful-install statistics.
The Markdown summary lists successful installs and total attempts for each manager and state.
On POSIX hosts, a timed-out install receives process-group cleanup outside the measured interval.
The cleanup sends SIGTERM first.
If the group remains after one second, the cleanup sends SIGKILL.
If a process-group probe returns `EPERM`, cleanup checks the process table for live members.
The fallback treats empty and zombie-only groups as exited. Live groups still require cleanup.
The median averages the middle two values for an even sample count.
The p95 uses the nearest rank. With ten samples, p95 equals the maximum.
The harness waits for vlt background workers outside the measured interval before the next install or cache reset.
Set `LPM_NPM_FANOUT` only for an explicit concurrency test.

## Production-readiness harness

`run-install-readiness.mjs` is the current install-readiness harness. It is
meant for production-default decisions and cross-package-manager references,
not for one-off hand-timed installs.

It provides:

- isolated temp project, `HOME`, package-manager cache, and `LPM_HOME`
- cold, lockfile-and-cache-warm rebuild, and up-to-date modes
- adjacent baseline and candidate pairs that alternate `AB` and `BA` order
- package-manager reference runs outside the measured lpm pairs
- configurable sample count, fixtures, package managers, lpm routes, lpm firewall modes, and lpm env cells
- JSON, Markdown, stdout/stderr, resolved fixture source, and per-run metrics artifacts
- peak resident-set size (RSS) for each install on macOS and Linux
- median, p95, maximum, IQR, and MAD distributions with material tail warnings
- expected/unexpected warning classification for known noisy installs
- top-package sweeps from a package-name file with offset/limit chunking

Cold mode starts without generated lockfiles or materialized install state.
Warm mode first seeds each package manager's cache/store and generated
lockfiles, then removes `node_modules` and `.lpm` throughout the workspace
before the counted run while preserving those lockfiles. Warm numbers are
therefore lockfile-and-cache-warm clean-project reinstalls, not lockfile-cold
resolutions or repeat no-op installs over an already materialized
`node_modules`.

Up-to-date mode runs one more install over the project materialized by the
previous successful install, so it measures the no-op state check.

When you use `--lpm-compare`, the harness runs each baseline and candidate
mode as an adjacent pair. It alternates the pair order for each sample.
Rows include the pair ID, pair order, sequence number, and start time.
The comparison fails if a pair is not adjacent.

The comparison uses separate wall-time and RSS limits. A regression must exceed
the percentage limit and the matching absolute limit. This rule rejects small
percentage changes in short or low-memory runs. The wall-time defaults are
20 ms for the median and 50 ms for p95. The RSS defaults are 16 MiB for the
median and 32 MiB for p95.

Bun, pnpm, and npm runs are reference measurements. They do not adjust the lpm
comparison for live-network changes. Use a local registry for merge gates.

Build lpm first:

```bash
cargo build --release --locked -p lpm-cli --bin lpm-rs
```

Run the harness self-test after changing warning or summary logic:

```bash
node bench/scripts/run-install-readiness.mjs --self-test
```

Capture the current lpm cold/warm/up-to-date reference first:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 10 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm \
  --modes cold,warm,up-to-date
```

Use `ci-cold` for lockfile replay with both the LPM metadata cache and content
store removed before the measured command. This mode is LPM-only and is useful
for adjacent baseline/candidate comparisons:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 10 \
  --fixtures /path/to/project \
  --managers lpm \
  --modes ci-cold \
  --lpm-binary baseline=/path/to/baseline/lpm-rs \
  --lpm-binary candidate=/path/to/candidate/lpm-rs \
  --lpm-compare baseline:candidate
```

Capture a one-off firewall-enabled reference without paying that cost on every
knob run:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 1 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm \
  --modes cold,warm,up-to-date \
  --lpm-firewall-modes off,report
```

Use `--lpm-firewall-modes off,enforce` for the fail-closed gate when the
benchmark environment has LPM auth, for example through `LPM_TOKEN`.

Capture an apples-to-apples package-manager reference snapshot when needed:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 5 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm,bun,pnpm,npm \
  --modes cold,warm,up-to-date \
  --lpm-firewall-modes off,report
```

Compare one candidate lpm knob against current lpm:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 10 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm \
  --modes cold,warm,up-to-date \
  --lpm-cell current \
  --lpm-cell cap:LPM_V2_FINALIZE_PERMITS=2
```

Compare the exact-version-doc experimental path explicitly:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 5 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm \
  --modes cold \
  --lpm-cell current \
  --lpm-cell exact-doc:LPM_EXPERIMENTAL_INSTALLER_SPIKE=1,LPM_INSTALLER_SPIKE_BENCHMARK_ONLY=1,LPM_INSTALLER_SPIKE_GRAPH=resolve-worklist,LPM_INSTALLER_SPIKE_PARITY=deny,LPM_INSTALLER_SPIKE_EXACT_DOC=1
```

Run a top-package correctness sweep in chunks:

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 1 \
  --top-npm-file bench/top-npm-audit/top-100.txt \
  --top-npm-offset 0 \
  --top-npm-limit 25 \
  --managers lpm \
  --modes cold \
  --lpm-cell current \
  --lpm-cell exact-doc:LPM_EXPERIMENTAL_INSTALLER_SPIKE=1,LPM_INSTALLER_SPIKE_BENCHMARK_ONLY=1,LPM_INSTALLER_SPIKE_GRAPH=resolve-worklist,LPM_INSTALLER_SPIKE_PARITY=deny,LPM_INSTALLER_SPIKE_EXACT_DOC=1 \
  --allow-failures
```

When `--top-npm-file` is used, lpm runs default to
`LPM_TYPOSQUAT_GUARD=0`. This sweep is meant to sample broad install
correctness, package identity, parity mismatches, and warnings; typosquat
policy can be audited separately without blocking the long-tail install
surface. Pass `--lpm-typosquat-guard default` to keep the production guard on.

Fixture names built in today:

- `dogfood`
- `nest`
- `vite-react`
- `vitepress`
- `vitepress-workspace`
- `native-sharp`

The harness also accepts `name=/path/to/project` and `pkg:<name>@<version>`
fixtures for focused checks and top-package sweeps.

`vitepress` is a generated consumer of the published `vitepress@1.5.0`
package. `vitepress-workspace` explicitly selects
`bench/fixtures/vitepress-docs`, the tracked workspace-source fixture used for
workspace compatibility checks.

For production-default decisions, keep competitor and firewall-enabled runs as
reference snapshots. Legacy proxy routes remain available for focused routing
checks, but normal knob work should usually compare current lpm against one
candidate lpm cell, with 5+ samples and round-robin ordering.

For a landing decision, compare the exact `main` and candidate binaries in one
run. The harness pairs rows by fixture, mode, and sample. It fails on a clear
wall-time regression or an incomplete pair. It reports exit code 2 when the
data is inconclusive.

```bash
node bench/scripts/run-install-readiness.mjs \
  --samples 10 \
  --fixtures dogfood,nest,vitepress \
  --managers lpm,bun,pnpm \
  --modes cold,warm,up-to-date \
  --lpm-binary main=/tmp/lpm-main \
  --lpm-binary candidate=/tmp/lpm-candidate \
  --lpm-compare main:candidate \
  --rss-median-regression-pct 5 \
  --rss-median-regression-mb 16
```

The default wall-time limits are 5% and 20 ms for the median, and 10% and
50 ms for p95. A regression must exceed both limits. Stage metrics identify
the source of a change, but they do not control the verdict. Use
`--allow-inconclusive` only when a caller records and reviews the result.

Every install subprocess has a timeout, defaulting to 10 minutes. Override it
with `--timeout-ms` for top-package sweeps that need a different failure bound.

Rows include `expected_warnings` and `unexpected_warnings`. Expected warning
families currently cover npm/npx bin-shadow notices from bundled npm fixtures,
Husky's missing `.git` message in copied fixtures, and Vite's CJS API
deprecation note. Unknown warning lines remain visible in `rows.json`,
`metrics.json`, per-run `warnings.json`, `warning-summary.json`,
`warning-summary.md`, and the summary's `Warnings exp/unknown` column.

## Runtime-readiness harness

`run-runtime-readiness.mjs` compares prebuilt `main` and candidate binaries
across `lpm run` and `lpm dev`. It does not build either binary. This keeps the
required disk-space check outside the harness and prevents an implicit Cargo
build from modifying the benchmark environment.

The fixed PR profile covers:

- package scripts without `lpm.json`
- `.node-version`, `.nvmrc`, and `lpm.json` managed-runtime selector precedence
- explicit env mapping
- root Node plus workspace-member Bun
- 10-task and 100-task deep and wide task graphs
- cold and warm 10-task output-producing cache chains
- a 10-package deep workspace `^task` chain
- cold and warm workspace-cache graphs with 10 tasks
- cold and warm 1 MiB workspace lockfiles shared by ten cached tasks
- a 1 MiB hot task-cache restore
- two concurrent writers that publish one complete cache entry
- single-service and dependency-ordered multi-service dev
- 10-service deep and wide dependency graphs
- simultaneous projects with different runtimes and env values
- a concurrent first install into one shared runtime home
- descendant cleanup after signalling only the LPM process
- crash/restart cleanup for signal-resistant descendants
- 4 MiB of newline-free service output
- a 1 MiB HTTP readiness body, which must not inflate the CLI process
- a 1 MiB tunneled response through a local deterministic relay

The full profile adds 100-task and 1,000-task output-producing cache chains,
100-package and 1,000-package deep workspace `^task` chains, and 100-task and
1,000-task workspace-cache graphs. The workspace-cache graphs combine wide
upstream fan-in with a deep local task chain. The profile also adds 10 MiB and
50 MiB workspace lockfiles, with ten cached tasks per lockfile. It includes the
1,000-task deep and wide graphs and a 128 MiB hot task-cache restore. It also
adds 50-service graphs, four concurrent projects, and larger readiness and
tunnel responses. The profile includes tunnel fairness, WebSocket recovery,
and a local tunnel burst with the dashboard under a PTY. The PR profile has a
15-second scenario timeout. The 1,000-task output-producing cache-chain cells
have a three-minute timeout because they intentionally execute or restore all
1,000 dependency-ordered task boundaries.
The full profile has a 60-second timeout. `--timeout-ms` overrides either value.
Runtime downloads and tunnel traffic are local and deterministic. The harness
continuously drains output, retains only a bounded prefix and tail, and records
the complete byte count and SHA-256 digest. It samples the whole process tree
for resource use. It reports and gates startup, shutdown, root-process and full
process-tree peak and steady RSS, process count, file-descriptor count, and
thread count. FD and thread counts are maximum-observed sampled values, not
kernel-level peaks.

Use `--root-rss-*-regression-*` and
`--steady-root-rss-*-regression-*` to override the root-process RSS gates.
Run-to-completion scenarios do not have a steady-state RSS gate. A required
metric that is missing from either binary makes the comparison inconclusive.
RSS and process-count gates require at least three samples across 100 ms.
File-descriptor and thread-count gates require at least two detailed samples.
If a row does not meet these limits, the harness records
`advisory-insufficient-sampling` for that metric. This advisory result does not
make the full comparison inconclusive.
A correctness improvement from a failing baseline also makes performance
comparison inconclusive, because those rows do not measure equivalent work.

Every measured baseline/candidate pair is adjacent. Pair order alternates AB/BA,
and scenario order rotates by sample. The sample count must be even so both
binaries run first the same number of times. JSON, Markdown, bounded logs,
resource samples, runtime request counts, and survivor evidence are written to
a unique temporary artifact directory by default.

Run the harness self-test:

```bash
node bench/scripts/run-runtime-readiness.mjs --self-test
```

Run the PR profile after explicitly building both binaries:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile pr \
  --samples 4
```

Run the landing profile, including the PTY tunnel/dashboard cell:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --samples 10
```

Run only the task-graph cells:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --scenarios task/deep-10,task/wide-10,task/deep-100,task/wide-100,task/deep-1000,task/wide-1000 \
  --samples 10
```

Run only the workspace task-cache graphs:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --scenarios task/workspace-cache-cold-wide-deep-10,task/workspace-cache-warm-wide-deep-10,task/workspace-cache-cold-wide-deep-100,task/workspace-cache-warm-wide-deep-100,task/workspace-cache-cold-wide-deep-1000,task/workspace-cache-warm-wide-deep-1000 \
  --samples 10
```

Run only the deep task-cache and workspace-caret graphs:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --scenarios task/cache-cold-deep-10,task/cache-warm-deep-10,task/cache-cold-deep-100,task/cache-warm-deep-100,task/cache-cold-deep-1000,task/cache-warm-deep-1000,task/workspace-caret-deep-10,task/workspace-caret-deep-100,task/workspace-caret-deep-1000 \
  --samples 10
```

Run the workspace lockfile cells:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --scenarios cache/workspace-root-lock-cold-1mib-10-tasks,cache/workspace-root-lock-warm-1mib-10-tasks,cache/workspace-root-lock-cold-10mib-10-tasks,cache/workspace-root-lock-warm-10mib-10-tasks,cache/workspace-root-lock-cold-50mib-10-tasks,cache/workspace-root-lock-warm-50mib-10-tasks \
  --samples 10
```

Run only the task-cache cells:

```bash
node bench/scripts/run-runtime-readiness.mjs \
  --lpm-binary main=/tmp/lpm-main/release/lpm-rs \
  --lpm-binary candidate=/tmp/lpm-candidate/release/lpm-rs \
  --compare main,candidate \
  --profile full \
  --scenarios cache/hit-1mib,cache/hit-128mib,cache/hit-500-files,cache/hit-deep-path,cache/removes-stale-output,cache/concurrent-same-key-store,cache/workspace-root-lock-cold-1mib-10-tasks,cache/workspace-root-lock-warm-1mib-10-tasks,cache/workspace-root-lock-cold-10mib-10-tasks,cache/workspace-root-lock-warm-10mib-10-tasks,cache/workspace-root-lock-cold-50mib-10-tasks,cache/workspace-root-lock-warm-50mib-10-tasks \
  --samples 10
```

## Run/bin wrapper benchmark

`run-bin-benchmark.mjs` measures local script-runner and local-bin runner
overhead against the same generated fixture. Setup installs exact local
dependencies before timing; measured rows only execute `package.json` scripts
or local `node_modules/.bin` entries.

The suite reports p50 and p95 as primary metrics, with avg/min/max and raw
samples in the JSON artifact. Markdown and JSON are written to
`bench/perf-results/`.

```bash
node bench/scripts/run-bin-benchmark.mjs --self-test
node bench/scripts/run-bin-benchmark.mjs --list

ITERATIONS=3 WARMUP_ITERATIONS=1 \
  node bench/scripts/run-bin-benchmark.mjs
```

For a headline package-script runner comparison, use the dedicated preset:

```bash
bench/scripts/run-script-runner-benchmark.sh
```

That preset measures `lpm run`, `npm run`, `pnpm run`, and `bun run` on the
`noop` and `node-noop` package scripts. It writes timestamped Markdown and JSON
artifacts to `bench/perf-results/`. Include the heavier local-bin package-script
row with:

```bash
SCENARIOS='^(noop|node-noop|esbuild-version)$' \
  bench/scripts/run-script-runner-benchmark.sh
```

Useful knobs:

```bash
LPM_BIN=/path/to/lpm-rs NUB_BIN=/path/to/nub NUBX_BIN=/path/to/nubx \
  ITERATIONS=30 WARMUP_ITERATIONS=2 \
  node bench/scripts/run-bin-benchmark.mjs

GROUPS=script-runner SCENARIOS='noop|node-noop' \
  node bench/scripts/run-bin-benchmark.mjs

GROUPS=local-bin-runner RUNNERS='lpm-exec,lpm-shorthand,pnpm-exec,npx-no-install' \
  node bench/scripts/run-bin-benchmark.mjs
```

Script-runner rows cover `noop`, `node-noop`, and a script that invokes the
local native `esbuild` bin. Local-bin rows report native `esbuild --version`
and Node CLI `tsc --version` separately; do not collapse those into one
"faster than npx" claim, because target startup cost changes the wrapper
overhead ratio.

## Install pipeline benchmark scripts

The older scripts in this directory captured the walker/resolver fusion and
lifecycle-script benchmark methodology. They are kept so the same
measurements can be re-run after future install-pipeline changes.

## Scripts

| Script | What it measures |
|---|---|
| `run-5cell.sh` | Main 3-arm + bun benchmark on `bench/fixture-large` (266 packages). 3 lpm cells (`pubgrub-stream`, `greedy-stream`, `greedy-fusion`) × n iterations + n_bun bun control. Round-robin per outer iter so adjacent samples see similar network state. |
| `run-script-policy.sh` | Four cells: `lpm-default` / `lpm-yolo-autobuild` / `bun-default` / `bun-ignore-scripts`. Quantifies the `--ignore-scripts` ↔ `--policy=allow` like-for-like delta vs the apples-to-oranges default comparison. |
| `capture-samply-fusion.sh` | Single cold install with `samply record`, debug symbols enabled. Outputs flame-graph-loadable JSON + side `.syms.json` for offline symbolication. |
| `summarize.py` | Common summarizer for any of the result directories above. Prints per-arm medians, paired t-stats, and the fusion gates (hard ≤1500 ms, stretch ≤1000 ms, stdev ≤500 ms). |

## Usage

Build a release binary first (separate target dir avoids polluting the
dev incremental cache):

```bash
CARGO_TARGET_DIR=/tmp/lpm-rs-bench-target cargo build --release -p lpm-cli
```

The scripts hardcode `BIN=/tmp/lpm-rs-bench-target/release/lpm-rs` and
`FIXTURE=/Users/tolga/.../bench/fixture-large`. Update those two lines at
the top of each script if your paths differ. (Kept as hardcoded paths
rather than env vars to favor exact reproducibility over portability.)

Then run any of:

```bash
bench/scripts/run-5cell.sh        20  my-tag    # n=20 main bench, ~5 min wall
bench/scripts/run-script-policy.sh 10  pol-tag  # n=10 4-cell policy, ~3 min
bench/scripts/capture-samply-fusion.sh         # single sample + flamegraph
```

Re-summarize an existing result set without re-running:

```bash
python3 bench/scripts/summarize.py /tmp/lpm-fusion-bench/<tag>-results
```

The scripts wipe `~/.lpm/{cache,store}` and the fixture's `node_modules`
between iterations for cold-equal-footing measurement. Don't run them
while you have a real lpm install you care about cached.

## Canonical baseline (default fusion, n=20)

Use these as the reference any future bench should approximately reproduce.
Captured 2026-04-27 on Apple M-series, macOS 15.4.

| Arm | n=20 median | mean | trim-mean (10%) | stdev |
|---|---:|---:|---:|---:|
| pubgrub-stream | 4,338 ms | 4,744 ms | 4,542 ms | 996 ms |
| greedy-stream (`LPM_GREEDY_FUSION=0`) | 4,487 ms | 4,795 ms | 4,673 ms | 894 ms |
| **greedy-fusion (default)** | **938 ms** | **990 ms** | **945 ms** | **164 ms** |
| bun (n=10) | 804 ms | 842 ms | 829 ms | 112 ms |

**Key paired comparisons (n=20):**
- greedy-stream → greedy-fusion: Δ −3,804 ms, t = −18.81 (massively significant)
- pubgrub-stream → greedy-fusion: Δ −3,754 ms, t = −16.46
- greedy-fusion vs bun: 1.17× bun median

**Fusion gates (applied to fusion arm):**
- Hard ≤ 1,500 ms ✓ (562 ms margin)
- Stretch ≤ 1,000 ms ✓ (62 ms margin)
- Stdev ≤ 500 ms ✓ (3× below limit)

## "Is something off?" thresholds

When re-running after future changes, consider:

- **greedy-fusion median in 850-1,050 ms range:** all good, network/CDN
  variance dominates within this band.
- **greedy-fusion median in 1,050-1,200 ms range:** mild regression worth
  flagging but probably not blocking — re-run to rule out network noise
  (the W3-vs-W4 cross-run drift was ±20 ms, but bun's stdev hit 500+ ms
  on one of those days, so single-run noise can mask the real signal).
- **greedy-fusion median ≥ 1,200 ms:** real regression, investigate.
  Check `dispatcher.inflight_high_water` and `parked_max_depth` in any
  iter's JSON to confirm the dispatcher is healthy; spot-check `fetch_ms`
  vs the baseline 298 ms to localize where the regression lives.
- **stdev ≥ 500 ms:** tail-stability regression. Could be a deadlock / sync
  primitive contention issue in the dispatcher; probably wants a samply
  flamegraph capture before guessing.

## Raw bench data location

The original n=20/n=10 result directories lived at
`/tmp/lpm-fusion-bench/{w1-validation,w3-fusion,w4-default-flip,script-policy}-results/`
on the original measurement machine. They are not version-controlled here
(~11 MB, stale by definition). The medians and stdevs in the table above are
the authoritative summary; raw per-iter JSONs can be re-generated by
re-running the harness against any specific commit.
