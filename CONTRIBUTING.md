# Contributing to LPM

LPM is a security- and performance-sensitive package manager. Contributions should be narrowly scoped, tested at the correct layer, and explicit about compatibility and trust-boundary changes.

## Development setup

CI uses Rust 1.99.1, the release `rust-toolchain.toml` pins. Install that toolchain with `rustfmt` and Clippy, plus `cargo-nextest`:

```bash
rustup toolchain install 1.99.1 --component rustfmt,clippy
cargo install cargo-nextest --locked
```

Node.js 22 is required for npm wrapper, release-artifact, and some workflow tests. On Debian or Ubuntu, install the native keyring build dependencies:

```bash
sudo apt-get update
sudo apt-get install -y pkg-config libdbus-1-dev
```

Run Cargo commands below with Rust 1.99.1. Inside the repository, `rust-toolchain.toml` selects it for you.

## Testing changes

Run targeted tests while iterating:

```bash
cargo test -p lpm-common --locked
cargo test --locked -p lpm-cli-core --lib self_update
cargo nextest run --locked -p lpm-workflows --test workflows_install_core -E 'test(/^install::/) & test(install_single_package_via_mock_registry)'
```

For a bug, add a regression test that fails before the fix, then implement the fix. A feature or behavior change must include tests.

Use the correct test tier:

| Tier | Location | Purpose |
| --- | --- | --- |
| Workflow | `tests/workflows/tests/` | Default for multi-step CLI workflows; use `TempProject`, `lpm()`, and `MockRegistry`, and mount new files in a harness under `tests/workflows/tests/harnesses/` (or as a standalone `[[test]]` in `tests/workflows/Cargo.toml` if mutating process-wide env). |
| CLI binary | `crates/lpm-cli/tests/` | TTY/stdin, global state, parser/schema corpora, or minimal binary-only reproductions. |
| Integration | `tests/integration/tests/` | Cross-crate local pipelines that do not need the CLI binary. |
| Unit | Inline `#[cfg(test)]` modules | Pure helpers and internal invariants. |

Before opening a pull request, run the workspace tests the way pull request CI does:

```bash
cargo nextest run --locked --workspace --features lpm-cli/internal-test-sigstore-mock --no-run
scripts/ci/with-hermetic-workflow-cli.sh --prebuilt cargo nextest run --locked --workspace --features lpm-cli/internal-test-sigstore-mock --no-fail-fast --status-level slow --final-status-level fail
```

Also run the formatting and lint checks:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

CI also runs Clippy on Windows. To check code behind `cfg(windows)` from macOS or Linux, install mingw-w64 (`brew install mingw-w64`, or your distribution's package), so the build scripts that compile C can run. Then add the target once and run Clippy for it:

```bash
rustup target add x86_64-pc-windows-gnu
cargo clippy --workspace --all-targets --locked --keep-going --target x86_64-pc-windows-gnu -- -D warnings
```

The **Windows clippy** CI job checks `x86_64-pc-windows-msvc`. Its lint results can differ from this check only for code under `cfg(target_env)`, and the workspace has none for Windows.

List the exact commands and results in the pull request. The current [CI workflow](.github/workflows/ci.yml) is authoritative for additional platform, shell, npm, audit, and release checks.

### CI and the merge queue

`main` takes changes only through GitHub's merge queue, and branch protection requires one check, **CI gate**. A plan job reads each run's event and picks what it tests ([`scripts/ci/ci-plan.py`](scripts/ci/ci-plan.py)):

- **Pull request:** the whole workspace test suite on Linux, split across two runners, plus lint, clippy on every platform, the special-environment tests (keyring, user namespaces, Swift, release-mode signing) and the release, musl, HTTP/3, Miri and engine checks.
- **Merge queue:** the same on the commit that will land, which also holds the entries ahead of it, plus the audit-scale install fixture and the platform tier: the Windows filesystem gate and the focused macOS workspace tests. The focused macOS suite runs every crate's tests and the workflow tests whose source has macOS-specific code; Linux runs the other workflow tests.
- **Stacks:** `gh stack merge` queues every member, and the queue builds each on top of the ones ahead of it. The queue builds five entries at a time. A member waits for the highest member of its stack being built behind it, instead of building again, and fails with it, so a nine-member stack costs two builds and its batches land whole. A member with no higher member being built builds for itself. `gh stack merge` refuses while the members' pull request checks are still running.
- **macOS runners:** GitHub sometimes finds no macOS runner for a job and gives up on it after 15 to 40 minutes, reporting it as `abandoned`. Each macOS job then runs once more in the same run, and the gate accepts that attempt in place of the first once the run's jobs show the first never had a runner. The run still lists the first attempt as cancelled and concludes failed; **CI gate** is the verdict, and a release candidate reads it too. If the second attempt gets no runner either, the entry leaves the queue; queue it again.
- **Push to `main`:** a commit the queue built and passed only runs the hoisted-mode audit. Anything else on `main`, and the daily scheduled run, runs every tier, which also keeps `main`'s caches current.
- **Freeze:** while a release is being promoted, set the `MERGE_FREEZE` repository variable (`gh variable set MERGE_FREEZE --body "<reason>"`). Entries queued after that fail and leave the queue; enqueue them again once the variable is deleted. GitHub reads the variable when a run is queued, so entries already building can still land: wait until the queue is empty before promoting.

Release verification, before every nightly and stable release is built, runs what the queue leaves out: the Windows gate on ARM64, the 100,000-file extractor stress tests on both Windows architectures, every macOS workspace test, and the Windows compat audit.

## Contracts and documentation

- Public product language uses **env**. `vault` is reserved for internal crate and module names.
- New or changed `--json` output requires a JSON snapshot plus semantic assertions for stable fields such as error or doctor codes.
- User-facing behavior changes require corresponding documentation updates in [lpm-dev/rust-client-docs](https://github.com/lpm-dev/rust-client-docs).
- Performance-sensitive changes should include comparable before-and-after measurements at both microbenchmark and end-to-end levels where applicable.
- Never include credentials, tokens, private registry URLs, or private project data in tests, fixtures, issues, commits, or logs.

## Pull requests

Create a descriptive branch, keep unrelated changes out of the diff, and open a pull request against `main`. Do not push directly to `main`. CI must be green before merge, but green CI is not permission to merge without maintainer consent.

Keep commits and PR descriptions focused on the behavior being changed. Do not add deferred TODOs for work that can be completed in the same change. Source comments should explain only non-obvious invariants, interoperability contracts, security boundaries, or performance constraints.

Report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md).
