use super::parsers::{parse_advisor_slug, parse_global_alias, parse_script_policy};
use super::{InstallOmitCli, LinkerCli, OutdatedRegistryScope, VirtualStoreCli};
use crate::commands;
use clap::Args;

#[derive(Args)]
pub(crate) struct FetchArgs {
    /// Target platform for OS/CPU/libc package filters, e.g. linux/x64/glibc.
    #[arg(long, value_name = "OS/ARCH[/LIBC]", value_parser = commands::fetch::FetchPlatform::parse)]
    pub(crate) platform: Option<commands::fetch::FetchPlatform>,
}

#[derive(Args)]
pub(crate) struct TidyArgs {
    /// Remove unused dependency entries and reconcile lpm.lock/node_modules.
    #[arg(long)]
    pub(crate) fix: bool,
}

#[derive(Args)]
pub(crate) struct ResolveArgs {
    /// Packages to resolve (e.g., @lpm.dev/owner.package@^1.0.0)
    #[arg(required = true)]
    pub(crate) packages: Vec<String>,
    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with = "no_prefer_offline")]
    pub(crate) prefer_offline: bool,
    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,
    /// Direct-dependency resolution strategy (`highest` or `lowest-direct`).
    #[arg(
        long,
        value_name = "MODE",
        value_parser = crate::resolution_mode_config::parse_resolution_mode_cli
    )]
    pub(crate) resolution_mode: Option<lpm_resolver::ResolutionMode>,
    /// Only resolve versions published at or before this ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp.
    #[arg(long, value_name = "ISO-8601")]
    pub(crate) before: Option<String>,
}

#[derive(Args)]
pub(crate) struct InstallArgs {
    /// Packages to install (e.g., express@^4.0.0, @lpm.dev/neo.highlight).
    /// If omitted, installs all dependencies from package.json.
    #[arg(required_if_eq("global", "true"))]
    pub(crate) packages: Vec<String>,

    /// Install every package in the owning workspace.
    ///
    /// Discovers the workspace once, installs members in dependency order,
    /// and installs the workspace root last.
    #[arg(short = 'r', long, conflicts_with = "packages")]
    pub(crate) recursive: bool,

    /// Install only the current project, even at a workspace root.
    #[arg(long, conflicts_with = "recursive")]
    pub(crate) no_recursive: bool,

    /// Maximum number of workspace packages a recursive install runs
    /// concurrently. Overrides `LPM_WORKSPACE_CONCURRENCY` and automatic
    /// scheduling. Use 1 to install workspace packages sequentially.
    #[arg(long, value_name = "N", conflicts_with = "no_recursive")]
    pub(crate) workspace_concurrency: Option<std::num::NonZeroUsize>,

    /// Save as devDependencies instead of dependencies.
    #[arg(long, short = 'D', conflicts_with = "prod")]
    pub(crate) save_dev: bool,

    /// Omit dependency types from node_modules.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) omit: Vec<InstallOmitCli>,

    /// Install production dependencies only.
    #[arg(long, alias = "production")]
    pub(crate) prod: bool,

    /// Install without network (use lockfile + global store only).
    /// Cannot be combined with package specs.
    #[arg(long, conflicts_with_all = ["packages", "prefer_offline"])]
    pub(crate) offline: bool,

    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with_all = ["offline", "force", "no_prefer_offline"])]
    pub(crate) prefer_offline: bool,

    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,

    /// Refuse to update lpm.lock; fail if package.json and lpm.lock differ.
    #[arg(long, conflicts_with_all = ["no_frozen_lockfile", "packages"])]
    pub(crate) frozen_lockfile: bool,

    /// Disable the CI default frozen-lockfile behavior for this install.
    #[arg(long, conflicts_with = "frozen_lockfile")]
    pub(crate) no_frozen_lockfile: bool,

    /// Force full re-install: bypass the fast-exit hash check, skip the
    /// lockfile (force fresh resolution from registry), re-download all
    /// packages (even if already in the global store), and re-link
    /// node_modules from scratch.
    #[arg(long)]
    pub(crate) force: bool,

    /// Ignore locked versions in lpm.lock and resolve to the newest versions
    /// that satisfy package.json ranges.
    #[arg(long, conflicts_with_all = ["frozen_lockfile", "offline", "packages", "global"])]
    pub(crate) update: bool,

    /// Allow recently published packages (skip minimumReleaseAge check).
    #[arg(long)]
    pub(crate) allow_new: bool,

    /// Fail on tarball-URL deps that have no declared SRI integrity
    /// in the manifest. Without this flag,
    /// trust-on-first-use lets the first `lpm install` of a new
    /// tarball-URL dep accept whatever the URL returns and record
    /// the computed SRI in the lockfile; subsequent installs
    /// always verify. With `--strict-integrity`, that first-use
    /// path is disabled — manifests must declare the SRI inline
    /// (e.g. `"foo": "https://e.com/foo.tgz#sha512-…"`) to
    /// install. Recommended for CI to prevent supply-chain
    /// surprises on fresh installs.
    ///
    /// Lockfile-resident integrity is always trusted; the flag
    /// only affects the manifest-declaration boundary.
    #[arg(long)]
    pub(crate) strict_integrity: bool,

    /// Fail install when peer-dependency warnings or best-effort
    /// peer conflicts are detected. Default is warn-only, matching
    /// pnpm's current `strict-peer-dependencies=false` default.
    ///
    /// Precedence: this flag / `--no-strict-peer-dependencies` >
    /// `package.json > lpm > strictPeerDependencies` >
    /// `~/.lpm/config.toml > strict-peer-dependencies` > default
    /// (false).
    #[arg(long, conflicts_with = "no_strict_peer_dependencies")]
    pub(crate) strict_peer_dependencies: bool,

    /// Disable strict peer-dependency failures for this install,
    /// overriding project or user config.
    #[arg(long, conflicts_with = "strict_peer_dependencies")]
    pub(crate) no_strict_peer_dependencies: bool,

    /// Disable the hidden private fallback `node_modules/.lpm/node_modules/`
    /// so packages can only resolve explicitly declared dependencies and peers.
    #[arg(long, conflicts_with = "no_strict_hoist")]
    pub(crate) strict_hoist: bool,

    /// Keep the hidden private fallback `node_modules/.lpm/node_modules/`
    /// enabled for this install, overriding project, `.npmrc`, or user config.
    #[arg(long, conflicts_with = "strict_hoist")]
    pub(crate) no_strict_hoist: bool,

    /// Override the minimumReleaseAge cooldown for this install only.
    /// Accepts `<N>m` (minutes), `<N>h` (hours), `<N>d` (days), or plain `<N>` seconds.
    /// Use `0` to disable the cooldown for this invocation; any other
    /// value tightens or loosens the window vs. the disabled default /
    /// `package.json > lpm > minimumReleaseAge` /
    /// `~/.lpm/config.toml` key `minimum-release-age-secs`.
    ///
    /// The full precedence chain is `--min-release-age` (this flag,
    /// highest) → package.json →
    /// `~/.lpm/config.toml` → disabled default. `--allow-new` and this
    /// flag are independent escape hatches: `--allow-new` bypasses
    /// the check entirely; `--min-release-age=<dur>` adjusts the
    /// window that the check enforces.
    #[arg(long, value_name = "DUR")]
    pub(crate) min_release_age: Option<String>,

    /// Exempt a package name, exact version, or @scope/* from minimumReleaseAge.
    /// Repeatable. Alias selectors must use their canonical target name.
    #[arg(long, value_name = "SELECTOR")]
    pub(crate) min_release_age_exclude: Vec<String>,

    /// Direct-dependency resolution strategy (`highest` or `lowest-direct`).
    #[arg(
        long,
        value_name = "MODE",
        value_parser = crate::resolution_mode_config::parse_resolution_mode_cli,
        conflicts_with = "global"
    )]
    pub(crate) resolution_mode: Option<lpm_resolver::ResolutionMode>,

    /// Only resolve or accept versions published at or before this ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp.
    /// Overrides `LPM_BEFORE`; never bypassed by `--allow-new` or `minimumReleaseAgeExclude`.
    #[arg(long, value_name = "ISO-8601")]
    pub(crate) before: Option<String>,

    /// Skip the provenance-drift check for this
    /// specific package name (repeatable). The drift gate blocks
    /// on publisher identity changes between a prior approval
    /// and the candidate version; this flag opts out for a named
    /// package while keeping every other package's drift check
    /// live. Orthogonal to `--allow-new` — the cooldown and drift
    /// gates are independent.
    ///
    /// Prefer re-approving via `lpm approve-scripts` over
    /// ignoring the drift: re-approval captures the new
    /// publisher identity so the next install sees a clean
    /// reference. Use this flag only when the identity change
    /// is expected AND the user does not yet want to accept
    /// the new identity as the new approval baseline.
    #[arg(long, value_name = "PKG")]
    pub(crate) ignore_provenance_drift: Vec<String>,

    /// Blanket: skip the provenance-drift check for
    /// every resolved package. Composes with
    /// `--ignore-provenance-drift <pkg>` by superseding it — if
    /// both are passed, `-all` wins and the per-package list is
    /// ignored (drift checks are suppressed entirely for this
    /// invocation).
    #[arg(long)]
    pub(crate) ignore_provenance_drift_all: bool,

    /// Skip the cryptographic Sigstore verification step for this
    /// specific package name (repeatable). The Sigstore verifier
    /// (DSSE / Rekor body / Rekor SET / SCT / X.509 chain /
    /// identity-pin) is bypassed; the legacy identity-only parser
    /// still extracts the publisher / workflow_path / workflow_ref
    /// from the bundle so the drift gate has something to compare
    /// against. The trust binding records this observation as
    /// "unverified" (not "verified") so the audit trail captures
    /// the operator's downgrade.
    ///
    /// Orthogonal to `--ignore-provenance-drift`: one suppresses
    /// the *crypto* layer, the other suppresses the *drift* layer.
    /// Composing them is legal and may be appropriate when an
    /// upstream registry's bundle shape briefly drifts; the
    /// preferred remediation is to wait for the registry to fix it
    /// rather than persist this flag in CI.
    #[arg(long, value_name = "PKG")]
    pub(crate) unverified_provenance: Vec<String>,

    /// Blanket: skip the Sigstore verifier for every resolved
    /// package on this invocation. Composes with
    /// `--unverified-provenance <pkg>` by superseding it — if both
    /// are passed, `-all` wins and the per-package list is ignored
    /// (verification is suppressed entirely for this invocation).
    ///
    /// This is a per-invocation opt-out and prints a warning at install
    /// time. For a persistent fleet-wide posture (corporate-firewalled
    /// Rekor egress, air-gapped environments), prefer the operator-scoped
    /// knob: `[sigstore] verify = "off"` in `~/.lpm/config.toml`, or
    /// `lpm config sigstore --set off`. Those persisted knobs surface the
    /// degraded posture in `lpm doctor` so it isn't forgotten.
    #[arg(long)]
    pub(crate) unverified_provenance_all: bool,

    /// Linking mode: `linked` (default project-local virtual store with hidden
    /// fallback), `isolated` (strict pnpm-style virtual store, zero phantom deps),
    /// or `hoisted` (alias `flat`: real npm-v3 flat `node_modules` with physical
    /// directories and zero `.lpm/` symlinks). Overrides
    /// `package.json > lpm > linker`, `~/.lpm/config.toml > linker`, and
    /// `LPM_LINKER`.
    #[arg(long, value_enum)]
    pub(crate) linker: Option<LinkerCli>,

    /// Virtual store placement for `linked` and `isolated` linker modes:
    /// `local` (default `node_modules/.lpm/`) or `global`
    /// (`~/.lpm/store/v2/links/`). Overrides `package.json > lpm > virtualStore`,
    /// `~/.lpm/config.toml > virtual-store`, and `LPM_VIRTUAL_STORE`.
    #[arg(long = "virtual-store", value_enum)]
    pub(crate) virtual_store: Option<VirtualStoreCli>,

    /// Install package-published LPM.dev skills for this invocation.
    #[arg(long, conflicts_with = "no_skills")]
    pub(crate) skills: bool,

    /// Skip skills for this run: package-published LPM.dev skills and the
    /// project's recorded agent skills.
    #[arg(long, conflicts_with = "skills")]
    pub(crate) no_skills: bool,

    /// Disable post-install security summary (faster CI).
    #[arg(long)]
    pub(crate) no_security_summary: bool,

    /// Include install timing diagnostics in `--json` output.
    #[arg(long)]
    pub(crate) timing: bool,

    /// Automatically run `lpm rebuild` for trusted packages after install.
    ///
    /// Redundant under `--policy=allow` / `--yolo` (auto-build fires
    /// at install time when policy is allow, regardless of this flag).
    /// Still useful under the default `deny` policy when you have an
    /// established trust set and want to skip the explicit
    /// `lpm rebuild` step.
    #[arg(long)]
    pub(crate) auto_build: bool,

    /// Use warning-only root and dependency engine checks for this invocation.
    ///
    /// By default, LPM enforces `engines.lpm` and `engines.node` from the
    /// workspace root while warning on dependency `engines.node` mismatches.
    /// Setting `engine-strict = true` explicitly (in `package.json > lpm >
    /// engineStrict`, `.npmrc`, or `~/.lpm/config.toml`) enforces dependency
    /// `engines.node` strictly as well. Pass this flag to install with warnings.
    ///
    /// Precedence: this flag > `package.json > lpm > engineStrict`
    /// > project `.npmrc` > `~/.lpm/config.toml > engine-strict` > user `.npmrc`
    /// > default (root strict, dependencies warn-only).
    #[arg(long)]
    pub(crate) no_engine_strict: bool,

    /// Add an audit summary after a successful install. JavaScript installs
    /// use the `lpm audit` scan. Explicit Swift installs use fetched Registry
    /// metadata. Both paths include severity counts and Critical details.
    ///
    /// The summary is informational only — vulnerabilities found
    /// here NEVER fail the install. Run `lpm audit --fail-on=...`
    /// explicitly if you want a gating audit.
    ///
    /// Precedence chain (highest first):
    ///   1. `--audit-after-install` / `--no-audit-after-install`
    ///      (this flag pair, mutually exclusive)
    ///   2. `LPM_AUDIT_AFTER_INSTALL` env (`1`/`true` → on,
    ///      `0`/`false` → off)
    ///   3. `~/.lpm/config.toml > audit-after-install = true`
    ///   4. Default: off
    #[arg(long, conflicts_with = "no_audit_after_install")]
    pub(crate) audit_after_install: bool,

    /// Suppress audit-after-install for this invocation regardless
    /// of env / config. The feature is off by default, so this flag
    /// is only meaningful when a global config or env setting has
    /// turned it on — it lets an operator opt out for a single run
    /// without editing the persistent setting.
    #[arg(long, conflicts_with = "audit_after_install")]
    pub(crate) no_audit_after_install: bool,

    /// Lifecycle-script policy override for dependency install scripts.
    ///
    /// `deny` (default): LPM blocks dependency install scripts by default
    /// until you approve them with `lpm approve-scripts`. Your project's
    /// own lifecycle scripts can still run, including with `--policy=deny`.
    /// The install-time build hint lists blocked dependency candidates so
    /// you can review and approve them before dependency scripts execute.
    ///
    /// `allow`: runs every dependency lifecycle script during
    /// `lpm install`, without the tier gate. Matches `npm install`
    /// / `pnpm install` / `bun install` default semantics. The
    /// trust check is bypassed because you opted in explicitly.
    ///
    /// `triage`: four-layer tiered gate. Auto-runs when every
    /// unbuilt scripted dependency is trusted/green; if any amber or
    /// red remains, scripts defer to `lpm approve-scripts` review
    /// unless an explicit auto-build signal is set. On project
    /// installs that signal is `--auto-build` or
    /// `package.json > lpm > scripts.autoBuild = true`; on global
    /// installs (`-g`), only `--auto-build` applies — `-g` uses a
    /// synthesized package.json that does not project per-project
    /// script knobs. Greens auto-execute in the filesystem sandbox;
    /// ambers and reds never auto-execute. The portable layers run
    /// every time; the LLM advisor is consulted only when configured
    /// (see `--advisor`).
    ///
    /// Precedence: this flag > `package.json > lpm > scriptPolicy`
    /// > `~/.lpm/config.toml` key `script-policy` > default (deny).
    ///
    /// On `-g` the `package.json` tier is N/A; the chain collapses to
    /// CLI flag > `~/.lpm/config.toml` > default.
    ///
    /// On `lpm install -g`, approve blocked dependency scripts with
    /// `lpm approve-scripts --global` and then run `lpm global rebuild <pkg>`
    /// to execute the approved scripts without removing your approvals.
    ///
    /// Mutually exclusive with `--yolo` and `--triage`.
    #[arg(
        long,
        value_name = "deny|allow|triage",
        value_parser = parse_script_policy,
        conflicts_with_all = ["yolo", "triage_alias"],
    )]
    pub(crate) policy: Option<String>,

    /// Alias for `--policy=allow`. Runs every dependency lifecycle script
    /// during `lpm install` without the tier gate — auto-build
    /// fires automatically; no separate `--auto-build` flag needed.
    ///
    /// See `--policy` for running approved scripts on global tools
    /// (`lpm global rebuild <pkg>`).
    ///
    /// Mutually exclusive with `--policy` and `--triage`.
    #[arg(long, conflicts_with_all = ["policy", "triage_alias"])]
    pub(crate) yolo: bool,

    /// Alias for `--policy=triage`. Enables the tiered gate: greens
    /// auto-approve and run in the sandbox; ambers and reds route
    /// to `lpm approve-scripts` for manual review.
    ///
    /// See `--policy` for running approved scripts on global tools
    /// (`lpm global rebuild <pkg>`).
    ///
    /// Mutually exclusive with `--policy` and `--yolo`.
    #[arg(long = "triage", id = "triage_alias", conflicts_with_all = ["policy", "yolo"])]
    pub(crate) triage_alias: bool,

    /// Override the triage advisor for this run.
    /// Valid values: `none` | `claude-cli` | `codex` | `ollama`.
    ///
    /// Precedence (highest first): this flag → `lpm.triageAdvisor`
    /// in `package.json` → `triage-advisor` in `~/.lpm/config.toml`
    /// → default `none`. Only consulted when the effective
    /// script-policy is `triage`; under `deny` / `allow` the
    /// advisor is never invoked.
    ///
    /// Unknown slugs are rejected at parse time (rather than
    /// silently degrading) so a typo never produces a portable-only
    /// run while the user thinks they configured an uplift.
    #[arg(
        long,
        value_name = "none|claude-cli|codex|ollama",
        value_parser = parse_advisor_slug,
    )]
    pub(crate) advisor: Option<String>,

    /// Filter workspace members. Same grammar as `lpm run --filter`.
    /// During a workspace refresh, the selected members' required
    /// workspace dependency closure is installed as well.
    ///
    /// Examples:
    /// - `lpm install --filter web` refreshes web and its workspace dependencies.
    /// - `lpm install react --filter web` adds react to web.
    ///
    /// Mutually exclusive with `-w`.
    #[arg(long, value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter: Vec<String>,

    /// Filter workspace members with production dependency closures.
    /// Same grammar as `--filter`, but `...` and `^...` do not walk
    /// `devDependencies` edges.
    #[arg(long = "filter-prod", value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter_prod: Vec<String>,

    /// Ignore changed files matching this git-diff glob when evaluating
    /// `[git-ref]` filters. Can be passed multiple times.
    #[arg(long = "changed-files-ignore-pattern")]
    pub(crate) changed_files_ignore_pattern: Vec<String>,

    /// Treat changed files matching this git-diff glob as tests, so
    /// reverse git-ref closures do not fan out to dependents from them.
    #[arg(long = "test-pattern")]
    pub(crate) test_pattern: Vec<String>,

    /// Target the workspace root `package.json` instead of the
    /// current member. Mutually exclusive with `--filter`. Use when
    /// adding tooling packages that belong at the root rather than
    /// in a specific member (e.g., shared dev dependencies).
    #[arg(
        short = 'w',
        long = "workspace-root",
        conflicts_with_all = ["filter", "filter_prod", "changed_files_ignore_pattern", "test_pattern"]
    )]
    pub(crate) workspace_root: bool,

    /// Exit non-zero if `--filter` matches no members. Recommended
    /// in CI to catch typo'd filters.
    #[arg(long)]
    pub(crate) fail_if_no_match: bool,

    /// Skip interactive install prompts and use their defaults.
    ///
    /// Proceeds when a filtered install mutates multiple workspace
    /// members. For a Swift package with multiple eligible targets,
    /// selects the first target.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Save the exact resolved version to `package.json` instead of
    /// the default `^resolvedVersion`. Mutually exclusive with
    /// `--tilde` and `--save-prefix`.
    ///
    /// Example: `lpm install zod --exact` saves `"zod": "4.3.6"`.
    #[arg(long, conflicts_with_all = ["tilde", "save_prefix"])]
    pub(crate) exact: bool,

    /// Save `~resolvedVersion` to `package.json` instead of the
    /// default `^resolvedVersion`. Mutually exclusive with `--exact`
    /// and `--save-prefix`.
    ///
    /// Example: `lpm install zod --tilde` saves `"zod": "~4.3.6"`.
    #[arg(long, conflicts_with_all = ["exact", "save_prefix"])]
    pub(crate) tilde: bool,

    /// Override the manifest save prefix for this install. Valid
    /// values: `^`, `~`, or `""` (empty for exact, no prefix).
    /// `*` is not accepted — wildcards must be requested per-package
    /// via `pkg@*`. Mutually exclusive with `--exact` and `--tilde`.
    ///
    /// Example: `lpm install zod --save-prefix '~'` saves `"zod": "~4.3.6"`.
    #[arg(
        long,
        value_name = "PREFIX",
        value_parser = crate::save_spec::SavePrefix::parse_value,
        conflicts_with_all = ["exact", "tilde"]
    )]
    pub(crate) save_prefix: Option<crate::save_spec::SavePrefix>,

    /// Save matching package specs through the root catalog instead of
    /// writing a direct range. `--catalog` uses the default catalog and
    /// writes `"catalog:"`; `--catalog=<name>` uses a named catalog and
    /// writes `"catalog:<name>"`. The package must already exist in that
    /// catalog and the resolved version must satisfy the catalog range.
    #[arg(
        long,
        value_name = "NAME",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "default",
        conflicts_with_all = ["exact", "tilde", "save_prefix"],
        requires = "packages",
    )]
    pub(crate) catalog: Option<String>,

    /// Install the package globally into `~/.lpm/global/` instead of
    /// into a project's `node_modules/`. Exposes the package's bin
    /// entries on PATH via `~/.lpm/bin/`.
    ///
    /// Example: `lpm install --global eslint`, `lpm install -g typescript`
    #[arg(
        long,
        short = 'g',
        conflicts_with_all = [
            "recursive",
            "save_dev",
            "omit",
            "prod",
            "offline",
            "frozen_lockfile",
            "no_frozen_lockfile",
            "force",
            "skills",
            "timing",
            "audit_after_install",
            "no_audit_after_install",
            "workspace_concurrency",
            "filter",
            "filter_prod",
            "changed_files_ignore_pattern",
            "test_pattern",
            "workspace_root",
            "fail_if_no_match",
            "yes",
            "catalog",
        ],
    )]
    pub(crate) global: bool,

    /// Resolve a command-name collision by transferring ownership of
    /// `<CMD>` to the package being installed. The previous owner
    /// keeps their row but loses that command from PATH; the new
    /// shim points at this install.
    ///
    /// Repeatable. Only meaningful with `-g`.
    ///
    /// Example: `lpm install -g foo --replace-bin serve --replace-bin lint`
    #[arg(long = "replace-bin", value_name = "CMD", requires = "global")]
    pub(crate) replace_bin: Vec<String>,

    /// Install a declared bin under a different PATH name.
    /// Format: `<orig>=<alias>` — `<orig>` must be a bin the package
    /// declares, `<alias>` is the PATH name. Multiple mappings
    /// comma-separated or via repeated flags.
    ///
    /// When set, the declared `<orig>` name is NOT emitted as a
    /// shim; only `<alias>` is. Only meaningful with `-g`.
    ///
    /// Example: `lpm install -g foo --alias serve=foo-serve,lint=foo-lint`
    #[arg(
        long = "alias",
        value_name = "ORIG=ALIAS",
        value_parser = parse_global_alias,
        requires = "global"
    )]
    pub(crate) alias: Vec<String>,

    /// Engage strict sandbox for this install's lifecycle scripts —
    /// filesystem containment, env scrubbing, and outbound network
    /// denial. Overrides any persistent `[sandbox] mode` config for
    /// this command only. Auto-build (`--auto-build` and the
    /// `package.json` key `lpm.scripts.autoBuild`) honors the same
    /// strict mode.
    ///
    /// Mutually exclusive with `--no-sandbox` and `--paranoid`
    /// (the alias).
    #[arg(
        long = "strict-sandbox",
        id = "install_strict_sandbox",
        conflicts_with_all = ["install_no_sandbox", "install_paranoid"],
    )]
    pub(crate) strict_sandbox: bool,

    /// Alias for `--strict-sandbox`. Same behaviour; ergonomic
    /// spelling. Mutually exclusive with `--no-sandbox` and
    /// `--strict-sandbox`.
    #[arg(
        long = "paranoid",
        id = "install_paranoid",
        conflicts_with_all = ["install_no_sandbox", "install_strict_sandbox"],
    )]
    pub(crate) paranoid: bool,

    /// Drop ALL containment for this install's lifecycle scripts.
    /// Scripts run with full host access — filesystem open, full
    /// env (credentials included), outbound network allowed. Reserve
    /// for debugging a sandbox false-positive. Persistent off-mode
    /// goes through `lpm config sandbox --set none` instead.
    ///
    /// Mutually exclusive with `--strict-sandbox` and `--paranoid`.
    #[arg(
        long = "no-sandbox",
        id = "install_no_sandbox",
        conflicts_with_all = ["install_strict_sandbox", "install_paranoid"],
    )]
    pub(crate) no_sandbox: bool,
}

#[derive(Args)]
pub(crate) struct UninstallArgs {
    /// Packages to remove (e.g., express, @lpm.dev/neo.highlight).
    #[arg(required = true)]
    pub(crate) packages: Vec<String>,

    /// filter workspace members. Same grammar as
    /// `lpm run --filter`. Mutually exclusive with `-w`.
    ///
    /// Example: `lpm uninstall lodash --filter web` removes lodash from
    /// `packages/web/package.json` only.
    #[arg(long, value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter: Vec<String>,

    /// Filter workspace members with production dependency closures.
    /// Same grammar as `--filter`, but `...` and `^...` do not walk
    /// `devDependencies` edges.
    #[arg(long = "filter-prod", value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter_prod: Vec<String>,

    /// Ignore changed files matching this git-diff glob when evaluating
    /// `[git-ref]` filters. Can be passed multiple times.
    #[arg(long = "changed-files-ignore-pattern")]
    pub(crate) changed_files_ignore_pattern: Vec<String>,

    /// Treat changed files matching this git-diff glob as tests, so
    /// reverse git-ref closures do not fan out to dependents from them.
    #[arg(long = "test-pattern")]
    pub(crate) test_pattern: Vec<String>,

    /// target the workspace root `package.json` instead
    /// of the current member.
    #[arg(
        short = 'w',
        long = "workspace-root",
        conflicts_with_all = ["filter", "filter_prod", "changed_files_ignore_pattern", "test_pattern"]
    )]
    pub(crate) workspace_root: bool,

    /// exit non-zero if `--filter` matches no members.
    #[arg(long)]
    pub(crate) fail_if_no_match: bool,

    /// Skip the interactive confirmation prompt when a filtered uninstall
    /// will mutate more than one workspace member's `package.json`. See the
    /// matching flag on `lpm install` for the full rationale.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Allow removal in CI even when the project or workspace has a lockfile.
    #[arg(long, conflicts_with = "global")]
    pub(crate) no_frozen_lockfile: bool,

    /// remove a globally-installed package.
    /// Mutually exclusive with `--filter` / `-w` / `--fail-if-no-match`
    /// (those are project-scoped).
    ///
    /// Example: `lpm uninstall -g eslint`
    ///
    /// Equivalent to `lpm global remove <pkg>` — both invocations
    /// route through the same `uninstall_global` implementation.
    #[arg(
        long,
        short = 'g',
        conflicts_with_all = [
            "filter",
            "filter_prod",
            "changed_files_ignore_pattern",
            "test_pattern",
            "workspace_root",
            "fail_if_no_match",
            "yes",
        ],
    )]
    pub(crate) global: bool,
}

#[derive(Args)]
pub(crate) struct AddArgs {
    /// Package(s) to add (e.g. `@lpm.dev/owner.package`, `react`).
    /// Optional when `--update` is passed (updates all tracked direct sources in `lpm-sources.json`).
    #[arg(value_name = "PACKAGE", required_unless_present = "update")]
    pub(crate) packages: Vec<String>,

    /// Target directory for extracted files.
    #[arg(long)]
    pub(crate) path: Option<String>,

    /// Skip interactive prompts, use defaults.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Force overwrite existing files without prompting.
    #[arg(long)]
    pub(crate) force: bool,

    /// Update tracked source package(s) using 3-way merge for locally edited files.
    #[arg(long)]
    pub(crate) update: bool,

    /// Keep local edits on 3-way merge conflicts during `--update`.
    #[arg(long, requires = "update", conflicts_with_all = ["theirs", "force"])]
    pub(crate) ours: bool,

    /// Take upstream changes on 3-way merge conflicts during `--update`.
    #[arg(long, requires = "update", conflicts_with_all = ["ours", "force"])]
    pub(crate) theirs: bool,

    /// Show what would be done without making changes.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Skip consumer dependency changes. Still copy Swift source dependencies.
    #[arg(long)]
    pub(crate) no_install_deps: bool,

    /// Install package-published LPM.dev skills for this invocation.
    #[arg(long, conflicts_with = "no_skills")]
    pub(crate) skills: bool,

    /// Skip package-published LPM.dev skills auto-install.
    #[arg(long, conflicts_with = "skills")]
    pub(crate) no_skills: bool,

    /// Resolve arguments as shadcn registry items (`@shadcn` or the shadcn registry directory).
    #[arg(long, conflicts_with = "from")]
    pub(crate) shadcn: bool,

    /// Disambiguate target registry source (`auto`, `npm`, `shadcn`).
    #[arg(long, value_enum, default_value_t = commands::add::AddSourceOrigin::Auto)]
    pub(crate) from: commands::add::AddSourceOrigin,

    /// Allow sending an environment variable to a shadcn registry host without prompting (`<host>:<ENV_VAR>`).
    #[arg(long = "allow-registry-env", value_name = "HOST:ENV_VAR")]
    pub(crate) allow_registry_env: Vec<String>,

    /// Import alias prefix (e.g., @/components). Overrides auto-detection.
    #[arg(long)]
    pub(crate) alias: Option<String>,

    /// Swift source-copy destination-directory suffix.
    ///
    /// SPM projects use `Sources/<NAME>`. Xcode projects and workspaces
    /// use `Packages/LPMComponents/Sources/<NAME>`. This does not add
    /// manifest dependencies or modify Xcode project wiring.
    #[arg(long, value_name = "NAME")]
    pub(crate) target: Option<String>,

    /// Use warning-only root and dependency engine checks.
    ///
    /// `lpm add` runs the engine gate before mutating
    /// `package.json` so a constraint violation can't leave the
    /// project partially modified. See `lpm install --no-engine-strict`
    /// for the precedence chain.
    #[arg(long)]
    pub(crate) no_engine_strict: bool,
}

#[derive(Args)]
pub(crate) struct OutdatedArgs {
    /// Limit checks to a single registry ecosystem.
    #[arg(long = "registry-only", value_enum, default_value_t = OutdatedRegistryScope::All)]
    pub(crate) registry_only: OutdatedRegistryScope,

    /// Check tracked source packages and shadcn items in `lpm-sources.json` for upstream updates.
    #[arg(long, conflicts_with_all = ["registry_only", "offline"])]
    pub(crate) sources: bool,

    /// Allow sending an environment variable to a shadcn registry host without prompting (`<host>:<ENV_VAR>`).
    #[arg(
        long = "allow-registry-env",
        value_name = "HOST:ENV_VAR",
        requires = "sources"
    )]
    pub(crate) allow_registry_env: Vec<String>,

    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with_all = ["no_prefer_offline", "offline"])]
    pub(crate) prefer_offline: bool,

    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with_all = ["prefer_offline", "offline"])]
    pub(crate) no_prefer_offline: bool,

    /// Use cached registry metadata only without making network requests (run `lpm outdated` online first to populate the cache).
    #[arg(long, conflicts_with_all = ["prefer_offline", "no_prefer_offline", "sources"])]
    pub(crate) offline: bool,
}

#[derive(Args)]
pub(crate) struct UpgradeArgs {
    /// Only upgrade the named direct dependency package(s).
    #[arg(value_name = "PACKAGE")]
    pub(crate) packages: Vec<String>,
    /// Upgrade to latest major versions (breaking changes).
    /// Non-interactive mode only; in interactive mode, major
    /// upgrades appear as separate rows you can toggle on.
    #[arg(long)]
    pub(crate) major: bool,
    /// Show what would be upgraded without making changes.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Force interactive mode even without a TTY.
    #[arg(long, short = 'i', conflicts_with_all = ["yes", "major"])]
    pub(crate) interactive: bool,
    /// Skip interactive prompts. Useful to force non-interactive mode at a TTY.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Prefer cached registry metadata (up to 24h stale) before revalidating over the network.
    #[arg(long, conflicts_with = "no_prefer_offline")]
    pub(crate) prefer_offline: bool,
    /// Disable `--prefer-offline` for this invocation even if configured via env or config files.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,
    /// Only upgrade to versions published at or before this ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp.
    #[arg(long, value_name = "ISO-8601")]
    pub(crate) before: Option<String>,
}

#[derive(Args)]
pub(crate) struct InitArgs {
    /// Skip prompts, use defaults.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
    /// Create an lpm.dev package (`@lpm.dev/<owner>.<name>`).
    #[arg(long, conflicts_with = "npm")]
    pub(crate) lpm: bool,
    /// Create an npm-compatible package name and publish config.
    #[arg(long, conflicts_with = "lpm")]
    pub(crate) npm: bool,
    /// Package name to write. For lpm.dev, this is the package half unless
    /// an `@lpm.dev/<owner>.<name>` value is provided.
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// lpm.dev owner or organization slug. Used only for lpm.dev packages.
    #[arg(long, conflicts_with = "npm")]
    pub(crate) owner: Option<String>,
    /// Do not create or update AGENTS.md.
    #[arg(long)]
    pub(crate) no_agents: bool,
    /// Generate lpm.config.json (and package.json if missing) from an existing
    /// shadcn registry.json manifest (defaults to `registry.json`).
    #[arg(
        long = "from-shadcn",
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = "registry.json"
    )]
    pub(crate) from_shadcn: Option<std::path::PathBuf>,
    /// Overwrite an existing lpm.config.json when importing with `--from-shadcn`.
    #[arg(long, requires = "from_shadcn")]
    pub(crate) force: bool,
}

#[derive(Args)]
pub(crate) struct CacheArgs {
    #[command(subcommand)]
    pub(crate) action: crate::commands::cache::CacheCmd,
}

#[derive(Args)]
pub(crate) struct StoreArgs {
    #[command(subcommand)]
    pub(crate) action: commands::store::StoreCmd,
}

#[derive(Args)]
pub(crate) struct CatalogArgs {
    #[command(subcommand)]
    pub(crate) action: commands::catalog::CatalogCmd,
}

#[derive(Args)]
pub(crate) struct GlobalArgs {
    #[command(subcommand)]
    pub(crate) action: commands::global::GlobalCmd,
}

#[derive(Args)]
pub(crate) struct SkillsArgs {
    #[command(subcommand)]
    pub(crate) action: crate::commands::skills::SkillsCmd,
}

#[derive(Args)]
pub(crate) struct RemoveArgs {
    /// Package to remove.
    pub(crate) package: String,
}

#[derive(Args)]
pub(crate) struct RebuildArgs {
    /// Specific packages to rebuild. If omitted, rebuilds all trusted packages.
    pub(crate) packages: Vec<String>,

    /// Rebuild all scripted packages. Untrusted execution requires signed authorization.
    #[arg(long)]
    pub(crate) all: bool,

    /// Rebuild scripted packages matching an `lpm query` selector.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector,
        conflicts_with_all = ["packages", "all"]
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,

    /// Preview what would be rebuilt without executing scripts.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Re-run scripts even for already-built packages.
    #[arg(long)]
    pub(crate) force: bool,

    /// Timeout per script in seconds (default: 300 = 5 minutes).
    #[arg(long)]
    pub(crate) timeout: Option<u64>,

    /// Refuse to run ANY scripts, even trusted ones.
    #[arg(long)]
    pub(crate) deny_all: bool,

    /// lifecycle-script policy override (see
    /// `lpm install --policy` for the shared semantics).
    ///
    /// For `lpm rebuild` specifically, the policy governs which
    /// scripted packages enter the rebuild set at the default
    /// branch (no `--all`, no explicit package names).
    ///
    /// `deny` (default): filters to
    /// `trustedDependencies`-trusted packages only.
    ///
    /// `allow`: includes every scripted package regardless of
    /// trust (close-out).
    ///
    /// `triage`: filters to trusted-only, but greens are
    /// auto-promoted  and appear in the rebuild
    /// set without explicit `trustedDependencies` entries.
    ///
    /// `--all` overrides the filter under every policy.
    ///
    /// Mutually exclusive with `--yolo` / `--triage`.
    #[arg(
        long,
        value_name = "deny|allow|triage",
        value_parser = parse_script_policy,
        conflicts_with_all = ["rebuild_yolo", "rebuild_triage_alias"],
    )]
    pub(crate) policy: Option<String>,

    /// alias for `--policy=allow`. Includes every
    /// scripted package in the rebuild set regardless of trust
    /// (close-out). Equivalent to `--all` at the
    /// selection step.
    #[arg(long = "yolo", id = "rebuild_yolo", conflicts_with_all = ["policy", "rebuild_triage_alias"])]
    pub(crate) yolo: bool,

    /// alias for `--policy=triage`. Greens are
    /// auto-promoted into the rebuild set ;
    /// ambers and reds require `lpm approve-scripts`
    /// approval before they run.
    #[arg(long = "triage", id = "rebuild_triage_alias", conflicts_with_all = ["policy", "rebuild_yolo"])]
    pub(crate) triage_alias: bool,

    /// drop ALL containment for
    /// this command. Scripts run with full host access — filesystem
    /// open, full env (credentials included), outbound network
    /// allowed. Reserve for debugging a sandbox false-positive
    /// that no other escape covers. Mutually exclusive with
    /// `--strict-sandbox` / `--paranoid` (both forms of opting
    /// INTO containment) and `--sandbox-log`.
    ///
    /// Persistent off-mode goes through `lpm config sandbox --set
    /// none` instead; this flag is the per-command escape only.
    #[arg(
        long,
        conflicts_with_all = ["sandbox_log", "rebuild_strict_sandbox", "rebuild_paranoid"]
    )]
    pub(crate) no_sandbox: bool,

    /// engage strict containment
    /// for this command — filesystem-write containment + env
    /// scrubbing + outbound network denial. Overrides any
    /// persistent `[sandbox] mode` config. Mutually exclusive
    /// with `--no-sandbox` and `--paranoid` (alias).
    #[arg(
        long = "strict-sandbox",
        id = "rebuild_strict_sandbox",
        conflicts_with_all = ["no_sandbox", "rebuild_paranoid"],
    )]
    pub(crate) strict_sandbox: bool,

    /// Alias for `--strict-sandbox`. Same
    /// behaviour; ergonomic spelling for "I always want this
    /// strict". Mutually exclusive with `--no-sandbox` and
    /// `--strict-sandbox`.
    #[arg(
        long = "paranoid",
        id = "rebuild_paranoid",
        conflicts_with_all = ["no_sandbox", "rebuild_strict_sandbox"],
    )]
    pub(crate) paranoid: bool,

    /// Run lifecycle scripts in diagnostic
    /// mode — rule triggers are reported to the unified log but not
    /// enforced. **Not a safety signal.** A clean run under
    /// `--sandbox-log` does NOT indicate the script would pass
    /// under the full sandbox; it only means the logged
    /// accesses were visible for review. To see the reported
    /// accesses, start `/usr/bin/log stream --style compact --predicate 'senderImagePath CONTAINS "Sandbox"'`
    /// in another terminal, from an administrator account, before
    /// the run; each line reads `Sandbox: <process>(<pid>)`. Recent
    /// macOS versions don't keep them for `log show`.
    ///
    /// macOS only: implemented via Seatbelt's
    /// `(allow (with report) default)` fallback. Linux landlock
    /// has no native observe-only primitive, so `--sandbox-log`
    /// on Linux errors at sandbox init with a remediation
    /// pointing at `--no-sandbox`. Mutually exclusive with
    /// `--no-sandbox`.
    #[arg(long)]
    pub(crate) sandbox_log: bool,

    /// Skip workspace-root engine enforcement. See
    /// `lpm install --no-engine-strict` for the precedence chain.
    #[arg(long)]
    pub(crate) no_engine_strict: bool,

    /// Trust strict hash-pinned `lpm.trustedDependencies` committed in `package.json`
    /// (verified against `lpm.lock` SRI integrity; blocked on initialized workstations
    /// unless unlocked; never weakens sandbox containment).
    #[arg(
        long = "trust-committed-approvals",
        id = "rebuild_trust_committed_approvals"
    )]
    pub(crate) trust_committed_approvals: bool,

    /// Pin the expected SHA-256 hash of the project's committed strict
    /// `lpm.trustedDependencies` manifest (implies `--trust-committed-approvals`).
    #[arg(
        long = "trust-manifest-hash",
        id = "rebuild_trust_manifest_hash",
        value_name = "SHA256"
    )]
    pub(crate) trust_manifest_hash: Option<String>,
}

#[derive(Args)]
pub(crate) struct UseArgs {
    /// Runtime spec or explicit action, e.g. `node@22`, `remove node@20`.
    pub(crate) args: Vec<String>,

    /// List installed runtime versions.
    #[arg(long, conflicts_with_all = ["pin", "remove"])]
    pub(crate) list: bool,

    /// Write the project pin without downloading a runtime.
    #[arg(long, conflicts_with_all = ["list", "remove"], requires = "args")]
    pub(crate) pin: bool,

    /// Remove installed managed runtimes matching a spec.
    #[arg(long, conflicts_with_all = ["list", "pin"], requires = "args")]
    pub(crate) remove: bool,
}

#[derive(Args)]
#[command(group(
    clap::ArgGroup::new("deploy_member")
        .args(["filter", "filter_prod"])
        .required(true)
        .multiple(true)
))]
pub(crate) struct DeployArgs {
    /// Output directory (e.g., `/prod/api`). Must be outside the workspace.
    pub(crate) output: String,

    /// Filter expression identifying the member to deploy. Must match
    /// exactly one workspace member. Same grammar as `lpm run --filter`.
    #[arg(long, value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter: Vec<String>,

    /// Filter expression using production dependency closures. May be
    /// used instead of or alongside `--filter`; the combined result must
    /// still match exactly one workspace member.
    #[arg(long = "filter-prod", value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter_prod: Vec<String>,

    /// Ignore changed files matching this git-diff glob when evaluating
    /// `[git-ref]` filters. Can be passed multiple times.
    #[arg(long = "changed-files-ignore-pattern")]
    pub(crate) changed_files_ignore_pattern: Vec<String>,

    /// Treat changed files matching this git-diff glob as tests, so
    /// reverse git-ref closures do not fan out to dependents from them.
    #[arg(long = "test-pattern")]
    pub(crate) test_pattern: Vec<String>,

    /// Overwrite the output directory if it is non-empty. Without this
    /// flag, deploy refuses to write into a non-empty directory.
    #[arg(long)]
    pub(crate) force: bool,

    /// Deploy production dependencies. This is the default.
    #[arg(long, conflicts_with = "dev")]
    pub(crate) prod: bool,

    /// Deploy devDependencies instead of production dependencies.
    #[arg(long, conflicts_with = "prod")]
    pub(crate) dev: bool,

    /// Omit optionalDependencies from the deploy output and resolver graph.
    #[arg(long = "no-optional")]
    pub(crate) no_optional: bool,

    /// Show what would be deployed without making any filesystem changes.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Skip the secret scan of the files the deploy copies (not
    /// recommended).
    #[arg(long)]
    pub(crate) allow_secrets: bool,

    /// Trust strict hash-pinned `lpm.trustedDependencies` committed in `package.json`
    /// (verified against `lpm.lock` SRI integrity; blocked on initialized workstations
    /// unless unlocked; never weakens sandbox containment).
    #[arg(
        long = "trust-committed-approvals",
        id = "deploy_trust_committed_approvals"
    )]
    pub(crate) trust_committed_approvals: bool,

    /// Pin the expected SHA-256 hash of the project's committed strict
    /// `lpm.trustedDependencies` manifest (implies `--trust-committed-approvals`).
    #[arg(
        long = "trust-manifest-hash",
        id = "deploy_trust_manifest_hash",
        value_name = "SHA256"
    )]
    pub(crate) trust_manifest_hash: Option<String>,
}

#[derive(Args)]
pub(crate) struct PatchArgs {
    /// Package selector: bare name (`lodash`), exact pin
    /// (`lodash@4.17.21`), or semver range (`lodash@^4.0.0`). Without
    /// `--range`, the resolved exact pin is persisted in `package.json`.
    /// Dist-tags (`latest`, `next`) are not accepted.
    #[arg(value_parser = crate::patch_engine::parse_patch_selector)]
    pub(crate) key: crate::patch_engine::PatchSelector,

    /// Persist a semver range key in `lpm.patchedDependencies` instead of
    /// pinning the exact staged version. Pass `--range` alone to keep a
    /// range selector or derive `^<version>`, or `--range <SEMVER_RANGE>`.
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "RANGE")]
    pub(crate) range: Option<String>,
}

#[derive(Args)]
pub(crate) struct PatchCommitArgs {
    /// The staging directory path printed by `lpm patch`.
    pub(crate) staging_dir: String,
}

#[derive(Args)]
pub(crate) struct PatchRemoveArgs {
    /// Patched package selector(s). Exact pins (`lodash@4.17.21`), semver
    /// range keys (`lodash@^4.0.0`), or bare names (`lodash`).
    #[arg(
        required = true,
        num_args = 1..,
        value_parser = commands::patch::parse_patch_remove_selector
    )]
    pub(crate) selectors: Vec<commands::patch::PatchRemoveSelector>,

    /// Preview the manifest/file changes without writing anything.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Remove manifest entries but leave patch files on disk.
    #[arg(long = "keep-file")]
    pub(crate) keep_file: bool,
}

#[derive(Args)]
pub(crate) struct FilterArgs {
    /// Filter expressions. Multiple expressions union; use `!expr` to
    /// exclude. Same grammar as `lpm run --filter`.
    #[arg(
        required_unless_present = "filter_prod",
        value_parser = super::parsers::parse_workspace_filter
    )]
    pub(crate) exprs: Vec<String>,

    /// Filter expressions evaluated with production dependency closures.
    #[arg(long = "filter-prod", value_parser = super::parsers::parse_workspace_filter)]
    pub(crate) filter_prod: Vec<String>,

    /// Ignore changed files matching this git-diff glob when evaluating
    /// `[git-ref]` filters. Can be passed multiple times.
    #[arg(long = "changed-files-ignore-pattern")]
    pub(crate) changed_files_ignore_pattern: Vec<String>,

    /// Treat changed files matching this git-diff glob as tests, so
    /// reverse git-ref closures do not fan out to dependents from them.
    #[arg(long = "test-pattern")]
    pub(crate) test_pattern: Vec<String>,

    /// Show the full structured selection trace (which filter matched
    /// each package and how). Without this flag, output is a terse name
    /// list suitable for piping into shell tools.
    #[arg(long)]
    pub(crate) explain: bool,

    /// Exit non-zero if no packages matched.
    #[arg(long)]
    pub(crate) fail_if_no_match: bool,
}

/// Explain why a package is in your dependency tree.
#[derive(Args)]
pub(crate) struct WhyArgs {
    /// Package to trace from the project root.
    #[arg(value_name = "PACKAGE")]
    pub(crate) package: String,

    /// Trace only the packages within this many levels. The project root
    /// counts as level 1, direct deps as level 2.
    #[arg(long)]
    pub(crate) depth: Option<std::num::NonZeroUsize>,

    #[command(flatten)]
    pub(crate) paths: WhyPathLimitArgs,
}

/// How many of a package's paths a why command shows.
#[derive(Args)]
pub(crate) struct WhyPathLimitArgs {
    /// Show at most this many paths (default 1000). The count of all paths
    /// is still reported.
    #[arg(long, value_name = "N", conflicts_with = "all_paths")]
    pub(crate) limit: Option<std::num::NonZeroUsize>,

    /// Show every path, however many there are.
    #[arg(long)]
    pub(crate) all_paths: bool,
}

impl WhyPathLimitArgs {
    /// The most paths to show, or `None` for every path.
    pub(crate) fn limit(&self) -> Option<usize> {
        if self.all_paths {
            return None;
        }
        Some(self.limit.map_or(
            crate::graph_render::DEFAULT_WHY_PATH_LIMIT,
            std::num::NonZeroUsize::get,
        ))
    }
}

#[derive(Args)]
pub(crate) struct GraphArgs {
    /// Package to show subtree for (optional — shows full graph if omitted).
    #[arg(value_name = "PACKAGE")]
    pub(crate) package: Option<String>,

    /// Output format: tree (default), dot, mermaid, json, stats, html.
    #[arg(long, value_enum, default_value_t = commands::graph::GraphFormat::Tree)]
    pub(crate) format: commands::graph::GraphFormat,

    /// Explain why a package is in your tree (show its paths from root).
    #[arg(long, name = "WHY")]
    pub(crate) why: Option<String>,

    /// With `--why`: show at most this many paths (default 1000). The
    /// count of all paths is still reported.
    #[arg(long, value_name = "N", requires = "WHY", conflicts_with = "all_paths")]
    pub(crate) limit: Option<std::num::NonZeroUsize>,

    /// With `--why`: show every path, however many there are.
    #[arg(long, requires = "WHY")]
    pub(crate) all_paths: bool,

    /// Truncate the graph to the given depth. The project root counts
    /// as level 1, direct deps as level 2. Applied at the graph level,
    /// so every output format (tree, dot, mermaid, json, stats, html)
    /// sees the same truncated set.
    #[arg(long)]
    pub(crate) depth: Option<std::num::NonZeroUsize>,

    /// Only show subtrees containing this package name.
    #[arg(long)]
    pub(crate) filter: Option<String>,

    /// Only show subtrees containing packages matching an `lpm query` selector.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,

    /// Only show production dependencies.
    #[arg(long, conflicts_with = "dev")]
    pub(crate) prod: bool,

    /// Only show devDependencies.
    #[arg(long)]
    pub(crate) dev: bool,

    /// With `--format html`: skip auto-opening the rendered file in the
    /// default browser. Useful in headless / CI environments where no
    /// display is available. The file is still written to
    /// `<project>/.lpm/graph.html`. No-op for other formats.
    #[arg(long)]
    pub(crate) no_open: bool,
}

#[derive(Args)]
pub(crate) struct MigrateArgs {
    /// Skip build+test verification after migration.
    #[arg(long)]
    pub(crate) skip_verify: bool,

    /// Don't configure .npmrc for the LPM registry.
    #[arg(long)]
    pub(crate) no_npmrc: bool,

    /// Don't show CI template hint (or generate with --ci).
    #[arg(long)]
    pub(crate) no_ci: bool,

    /// Generate a CI workflow template for the detected platform.
    #[arg(long)]
    pub(crate) ci: bool,

    /// Skip dependency installation. Verification and configuration remain enabled.
    #[arg(long)]
    pub(crate) no_install: bool,

    /// Parse and convert only, don't write any files.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Migrate packages the lockfile took from a registry that LPM wouldn't
    /// fetch them from, fetching them from the registry LPM routes them to
    /// (npm's, or the one .npmrc names) instead. A package that comes back
    /// at its locked version must still match the integrity the lockfile
    /// recorded.
    #[arg(long)]
    pub(crate) allow_registry_change: bool,

    /// Overwrite an existing lpm.lock. With --rollback, also restore files
    /// changed after the migration, files LPM can't tell it wrote, and files
    /// whose earlier content the backup keeps, each to the backup's copy.
    #[arg(long)]
    pub(crate) force: bool,

    /// Undo a previous migration from its backup in .lpm/migrate-backup/.
    #[arg(long, conflicts_with = "dry_run")]
    pub(crate) rollback: bool,

    /// Allow upgrading locked versions to newer releases satisfying package.json ranges.
    #[arg(long, conflicts_with_all = ["rollback", "no_install", "dry_run"])]
    pub(crate) update: bool,

    /// Reserved. The migrate flow is non-interactive today, so this
    /// flag is a no-op. It exists so scripts that already set `-y`
    /// continue to parse cleanly, and so the public CLI keeps the
    /// flag namespace once interactive prompts are wired in.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum DedupeStrategyCli {
    #[default]
    Locked,
    Highest,
}

#[derive(Args)]
pub(crate) struct DedupeArgs {
    /// Exit non-zero if deduplication would change lpm.lock without modifying any files.
    #[arg(long, conflicts_with = "lockfile_only")]
    pub(crate) check: bool,

    /// Compute and report deduplication changes without writing lpm.lock or node_modules.
    #[arg(long, conflicts_with = "lockfile_only")]
    pub(crate) dry_run: bool,

    /// Write the deduplicated lpm.lock without updating node_modules.
    #[arg(long, conflicts_with_all = ["check", "dry_run"])]
    pub(crate) lockfile_only: bool,

    /// Deduplication strategy: `locked` (default, collapses duplicates among currently
    /// locked versions without bumping unrelated packages) or `highest` (re-resolves
    /// using standard npm highest/latest preference without lockfile version pins).
    #[arg(long, value_enum, default_value_t = DedupeStrategyCli::Locked)]
    pub(crate) strategy: DedupeStrategyCli,

    /// Prefer cached registry metadata within the 24-hour staleness cap before
    /// revalidating over the network.
    #[arg(long, conflicts_with = "no_prefer_offline")]
    pub(crate) prefer_offline: bool,

    /// Disable `prefer-offline` for this command even if enabled in env or config.
    #[arg(long, conflicts_with = "prefer_offline")]
    pub(crate) no_prefer_offline: bool,
}
