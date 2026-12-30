use crate::commands;
use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct InternalSecurityPolicyArgs {
    #[arg(value_enum)]
    pub(crate) action: crate::security_approval::ManagedProtectionAction,
    /// The caller's name for this run, which the helper's record of what it
    /// moved aside carries (Windows).
    #[arg(long, value_name = "ID")]
    pub(crate) run: Option<String>,
}

pub(crate) use commands::cert::InternalCertStoreArgs;

#[derive(Args)]
pub(crate) struct InternalPackageSignalsArgs {
    /// The language whose source files are read.
    #[arg(long, value_enum, default_value_t = SignalsEcosystem::Js)]
    pub(crate) ecosystem: SignalsEcosystem,
    /// A Swift release's evaluated manifest (`swift package dump-package`
    /// output), for the quality checks that read it.
    #[arg(long, value_name = "PATH")]
    pub(crate) swift_manifest: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum SignalsEcosystem {
    Js,
    Swift,
    Rust,
    Python,
}

impl From<SignalsEcosystem> for lpm_security::behavioral::release::Ecosystem {
    fn from(ecosystem: SignalsEcosystem) -> Self {
        match ecosystem {
            SignalsEcosystem::Js => Self::Js,
            SignalsEcosystem::Swift => Self::Swift,
            SignalsEcosystem::Rust => Self::Rust,
            SignalsEcosystem::Python => Self::Python,
        }
    }
}

#[derive(Args)]
pub(crate) struct ConfigArgs {
    /// Action: get, set, delete (alias: unset), list (alias: ls), scripts,
    /// triage, sandbox, sigstore, signatures, trust-policy,
    /// trust-policy-ignore-after, trust-policy-exclude, exotic-subdeps,
    /// typosquat, firewall, integrity, release-age, release-age-policy,
    /// release-age-exclude, source-analysis, skills, lpm-skills, npm-skills,
    /// lpm-dev, lpm-insights, socket, vercel.
    /// Omit to open the guided configuration editor.
    pub(crate) action: Option<String>,
    /// Config key (for get/set/delete).
    pub(crate) key: Option<String>,
    /// Config value (for set).
    pub(crate) value: Option<String>,
    /// Non-interactive value for the `scripts` / `triage` /
    /// `sandbox` / `sigstore` / `signatures` / `trust-policy` /
    /// `trust-policy-ignore-after` / `exotic-subdeps` / `typosquat` /
    /// `firewall` / `integrity` / `release-age` / `release-age-policy` /
    /// `source-analysis` / `lpm-skills` / `npm-skills` / `lpm-insights`
    /// wizards. Required when stdin is not a TTY. Examples:
    ///   `lpm config scripts --set triage`
    ///   `lpm config triage --set claude-cli`
    ///   `lpm config sandbox --set strict`
    ///   `lpm config sigstore --set deny`
    ///   `lpm config sigstore --set scope=all`
    ///   `lpm config sigstore --set availability=strict`
    ///   `lpm config signatures --set true`
    ///   `lpm config trust-policy --set no-downgrade`
    ///   `lpm config trust-policy-ignore-after --set 180d`
    ///   `lpm config exotic-subdeps --set true`
    ///   `lpm config typosquat --set default`
    ///   `lpm config firewall --set enforce`
    ///   `lpm config integrity --set tree`
    ///   `lpm config release-age --set 3d`
    ///   `lpm config release-age-policy --set strict`
    ///   `lpm config lpm-skills --set false`
    ///   `lpm config npm-skills --set true`
    ///   `lpm config source-analysis --set true`
    ///   `lpm config lpm-insights --set false`
    #[arg(long = "set", value_name = "VALUE")]
    pub(crate) set: Option<String>,
    /// Allow `lpm config set` to save an arbitrary custom key that LPM does not recognize.
    #[arg(long)]
    pub(crate) custom: bool,
}

#[derive(Args)]
pub(crate) struct PolicyArgs {
    #[command(subcommand)]
    pub(crate) action: commands::policy::PolicyCmd,
}

#[derive(Args)]
pub(crate) struct FirewallArgs {
    #[command(subcommand)]
    pub(crate) action: commands::firewall::FirewallCmd,
}

#[derive(Args)]
pub(crate) struct SecurityArgs {
    #[command(subcommand)]
    pub(crate) action: commands::security::SecurityCmd,
}

#[derive(Args)]
pub(crate) struct TrustArgs {
    #[command(subcommand)]
    pub(crate) action: commands::trust::TrustCmd,
}

#[derive(Args)]
pub(crate) struct AuditArgs {
    #[command(subcommand)]
    pub(crate) action: Option<commands::audit::AuditCmd>,

    /// Minimum severity for the report and failure policy (info/low, moderate/medium, high, critical).
    #[arg(long, value_enum, conflicts_with_all = ["secrets", "fix"])]
    pub(crate) level: Option<commands::audit::AuditLevel>,

    /// CI exit code policy (`vuln`, `behavior`, `secrets`, or `all`).
    #[arg(
        long,
        value_enum,
        ignore_case = true,
        hide_possible_values = true,
        value_name = "POLICY",
        conflicts_with = "fix",
        long_help = "CI exit code policy: what triggers a non-zero exit code.\n\n\
  vuln     — only confirmed vulnerabilities (OSV/registry)\n\
  behavior — only critical/high behavioral flags\n\
  secrets  — only hardcoded secret findings from --secrets mode\n\
  all      — vulnerabilities and high/critical findings in regular mode, or secrets in --secrets mode\n\n\
Without --fail-on, regular audits fail on vulnerabilities and critical findings.\n\
`--fail-on vuln` skips behavioral source scanning and only requires OSV/registry completeness.\n\
Secret scans fail on any secret finding. Incomplete scans fail for the enabled scan phases."
    )]
    pub(crate) fail_on: Option<commands::audit::FailPolicy>,

    /// Scan installed packages for hardcoded secrets (API keys, tokens, private keys).
    #[arg(long)]
    pub(crate) secrets: bool,

    /// Alias for `lpm audit fix`.
    #[arg(long, conflicts_with = "secrets")]
    pub(crate) fix: bool,

    /// With `--fix`, show the fixes that would be applied without changing files.
    #[arg(long, requires = "fix")]
    pub(crate) dry_run: bool,

    /// Restrict the audit to packages matching an `lpm query` selector.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector,
        conflicts_with_all = ["secrets", "fix"]
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,

    /// Ignore `package.json > lpm.audit.ignore` advisory exceptions for this run.
    #[arg(long, conflicts_with = "secrets")]
    pub(crate) no_ignores: bool,

    /// Fail if any configured `lpm.audit.ignore` entry is expired, unused, or missing a reason or expiry.
    #[arg(long, conflicts_with_all = ["secrets", "fix", "no_ignores"])]
    pub(crate) strict_ignores: bool,

    /// Fail if any vulnerability was suppressed by `lpm.audit.ignore`.
    #[arg(long, conflicts_with_all = ["secrets", "fix", "no_ignores"])]
    pub(crate) fail_on_ignored: bool,
}

#[derive(Args)]
pub(crate) struct QueryArgs {
    /// Selector expression (e.g., ":eval", ":scripts:not(:built)", ":root > :network").
    #[arg(
        required_unless_present_any = ["count", "check"],
        value_parser = commands::query::parse_query_selector,
        long_help = "Selector expression (e.g., \":eval\", \":scripts:not(:built)\", \":root > :network\").\n\n\
Notes on compatibility and size selectors:\n\
  :engine(node, \"<ver>\") — tests compatibility with Node <ver>; packages with no declared\n\
                           `engines.node` constraint match as compatible so `:not(:engine(...))`\n\
                           selects only incompatible packages.\n\
  :size(<op><n><unit>)   — supports B, KB, KiB, MB, MiB, GB, and GiB (1024-based units)."
    )]
    pub(crate) selector: Option<commands::query::QuerySelector>,

    /// Show tag counts across all packages, grouped by severity.
    #[arg(long, conflicts_with_all = ["selector", "check", "assert_none", "expect", "query_verbose", "format", "from_lockfile", "explain", "against"])]
    pub(crate) count: bool,

    /// Run named query checks defined in `package.json > lpm > queries` (optionally filtered to one check name).
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "",
        value_name = "NAME",
        conflicts_with_all = ["selector", "count", "assert_none", "expect", "query_verbose", "format", "explain"]
    )]
    pub(crate) check: Option<String>,

    /// Show tag details for each match.
    // Long form only: `-V` is reserved globally for `--version`.
    #[arg(long)]
    pub(crate) query_verbose: bool,

    /// Exit with code 1 if any packages match or cannot be decided (CI gate; equivalent to `--expect 0`).
    #[arg(long, conflicts_with = "expect")]
    pub(crate) assert_none: bool,

    /// Assert the match count satisfies a comparison (e.g., `0`, `>0`, `<=3`, `!=1`).
    #[arg(
        long,
        alias = "expect-results",
        value_name = "EXPR",
        value_parser = commands::query::parse_expect_constraint
    )]
    pub(crate) expect: Option<lpm_security::query::ExpectConstraint>,

    /// Output format: list (default), count (number of matches), or mermaid (dependency subgraph diagram).
    #[arg(long, value_enum, default_value = "list")]
    pub(crate) format: commands::query::QueryFormat,

    /// Answer lockfile-native selectors directly from the lockfile without acquiring the store lock or reading installed files.
    #[arg(long)]
    pub(crate) from_lockfile: bool,

    /// Explain why each package matched (shortest path from root, matched predicates, behavioral file evidence, and undecided reasons).
    #[arg(long)]
    pub(crate) explain: bool,

    /// Compare the current lockfile against a baseline lockfile path or git ref (enables `:added` and `:changed`).
    #[arg(long, value_name = "REF_OR_PATH")]
    pub(crate) against: Option<String>,
}

#[derive(Args)]
pub(crate) struct LicensesArgs {
    /// Fail when a package has the selected license condition.
    ///
    /// Repeatable and comma-separated: `--fail-on copyleft,missing`.
    #[arg(long = "fail-on", value_enum, value_delimiter = ',')]
    pub(crate) fail_on: Vec<commands::licenses::LicenseFailOn>,

    /// Fail when a package declares this exact license expression.
    ///
    /// Repeatable and comma-separated: `--deny GPL-3.0 --deny AGPL-3.0`.
    #[arg(long, value_name = "LICENSE", value_delimiter = ',')]
    pub(crate) deny: Vec<String>,

    /// Restrict the license report and policy checks to packages matching an `lpm query` selector.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,
}

#[derive(Args)]
pub(crate) struct DoctorArgs {
    /// Run every catalog row, including registry/auth probes,
    /// tunnel lookup, lint+fmt subprocesses, TypeScript +
    /// plugin reachability, global-install hygiene, sandbox
    /// probe, and the full manifest-compat sweep. Default
    /// `lpm doctor` runs only the fast local-health preset.
    ///
    /// Ignored when a subcommand is provided.
    #[arg(long)]
    pub(crate) all: bool,

    /// Apply supported automatic fixes after one confirmation.
    ///
    /// Non-interactive and JSON runs require `--yes` when a fix is available.
    ///
    /// Ignored when a subcommand is provided.
    #[arg(long)]
    pub(crate) fix: bool,

    /// Confirm auto-fix actions (implies --fix) or explicit sandbox-setup changes.
    #[arg(long, short = 'y', global = true)]
    pub(crate) yes: bool,

    #[command(subcommand)]
    pub(crate) action: Option<DoctorAction>,
}

#[derive(Args)]
pub(crate) struct McpArgs {
    #[command(subcommand)]
    pub(crate) action: commands::mcp::McpAction,
}

#[derive(Args)]
pub(crate) struct ApproveScriptsArgs {
    /// Approve a specific package directly. Accepts `name`, `name@version`,
    /// or `name@version#artifact-id`. The qualified form disambiguates
    /// distinct artifacts at one coordinate. Skips the interactive walk.
    pub(crate) package: Option<String>,

    /// Bulk-approve every blocked package without per-package review.
    /// Loud — emits a warning banner. Mutually exclusive with `--list`.
    #[arg(long, conflicts_with = "list")]
    pub(crate) yes: bool,

    /// Read-only listing of the blocked set. No prompts, no mutations.
    /// Mutually exclusive with `--yes` and with the `package` argument.
    #[arg(long, conflicts_with_all = ["yes", "package"])]
    pub(crate) list: bool,

    /// close-out: preview decisions without mutating state.
    ///
    /// In project mode, `package.json`'s `trustedDependencies` stays
    /// untouched. In global mode,
    /// `~/.lpm/global/trusted-dependencies.json` stays untouched.
    /// The review flow (card rendering, interactive prompts, version
    /// diff surfaces) runs normally; only the write step is skipped.
    /// JSON envelopes carry `"dry_run": true` so agents can detect
    /// the mode.
    ///
    /// No-op when combined with `--list` (already read-only).
    /// Combines with `--yes`, `<pkg>`, the interactive walk, and
    /// with `--global` / `--json`.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// operate on the global blocked set (aggregated
    /// across every `lpm install -g` install root) instead of the
    /// current project. Approvals write to
    /// `~/.lpm/global/trusted-dependencies.json` rather than the
    /// project's `package.json`.
    #[arg(long)]
    pub(crate) global: bool,

    /// when used with `--global`, group blocked rows by
    /// top-level globally-installed package during list and interactive
    /// review. Auto-enabled when the blocked set exceeds 10 entries.
    /// Persisted approvals still remain per dependency binding row.
    /// It doesn't apply to `--yes` or to approving one package.
    #[arg(long, requires = "global", conflicts_with_all = ["yes", "package"])]
    pub(crate) group: bool,

    /// Intersect blocked packages with an `lpm query` selector before listing or approving.
    /// Approvals are always pinned to the exact matched package bindings.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector,
        conflicts_with_all = ["package", "global", "group", "sync_committed"]
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,

    /// Review and ratify strict hash-pinned `lpm.trustedDependencies` committed in
    /// `package.json` into this workstation's signed approval store.
    #[arg(
        long = "sync-committed",
        conflicts_with_all = ["package", "list", "global", "group", "query"]
    )]
    pub(crate) sync_committed: bool,

    /// Verify the committed approval manifest matches this SHA-256 hash before ratifying.
    #[arg(
        long = "trust-manifest-hash",
        value_name = "SHA256",
        requires = "sync_committed"
    )]
    pub(crate) trust_manifest_hash: Option<String>,
}

#[derive(Args)]
pub(crate) struct SbomArgs {
    /// SBOM output format.
    #[arg(long, value_enum, default_value_t = commands::sbom::SbomFormat::Cyclonedx)]
    pub(crate) format: commands::sbom::SbomFormat,

    /// Write the SBOM to a file instead of stdout.
    #[arg(short, long)]
    pub(crate) output: Option<std::path::PathBuf>,

    /// Fetch registry metadata and provenance attestations instead of
    /// using only local install metadata and cached provenance.
    #[arg(long = "registry-metadata")]
    pub(crate) registry_metadata: bool,

    /// Restrict SBOM components to packages matching an `lpm query` selector.
    #[arg(
        long,
        value_name = "SELECTOR",
        value_parser = commands::query::parse_query_selector
    )]
    pub(crate) query: Option<commands::query::QuerySelector>,
}

#[derive(Args)]
pub(crate) struct CertArgs {
    /// Action: status, trust, uninstall, generate, rotate, reconcile.
    pub(crate) action: String,

    /// Extra hostnames to include in the certificate SAN.
    #[arg(long)]
    pub(crate) host: Vec<String>,

    /// Additional project directories to reissue leaves for during rotate.
    #[arg(long = "project")]
    pub(crate) project: Vec<std::path::PathBuf>,

    /// Defer uninstalling the old CA for this many days (rotate only).
    /// Capped at 90.
    #[arg(long = "keep-old-trusted")]
    pub(crate) keep_old_trusted: Option<u32>,

    /// On rotate, exit non-zero instead of skipping projects whose dirs
    /// have disappeared from disk.
    #[arg(long = "fail-on-missing")]
    pub(crate) fail_on_missing: bool,

    /// Dry run for reconcile: report what would happen without mutating.
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,

    /// On rotate, make the new CA one that may sign any name, not only local
    /// ones, as a project with a public hostname needs. Its key could then
    /// sign a certificate for any site. Later rotations keep it so.
    #[arg(long = "no-name-constraints", conflicts_with = "name_constraints")]
    pub(crate) no_name_constraints: bool,

    /// On rotate, limit the new CA to local names again.
    #[arg(long = "name-constraints")]
    pub(crate) name_constraints: bool,
}

#[derive(Args)]
pub(crate) struct VaultArgs {
    /// Action: open (default), update, version.
    #[arg(default_value = "")]
    pub(crate) action: String,
}

/// Diagnostics inventory and explicit Windows sandbox setup.
/// Without a subcommand, run checks against the current project.
#[derive(Subcommand)]
pub(crate) enum DoctorAction {
    /// Preview Windows sandbox permissions. Add --apply from an administrator terminal to grant them.
    SandboxSetup {
        /// Project whose parent directories need metadata and traversal access.
        #[arg(long)]
        project: Option<std::path::PathBuf>,
        /// Additional directories whose ancestors need metadata access, such as a custom temp directory.
        #[arg(long = "metadata-dir")]
        metadata_dirs: Vec<std::path::PathBuf>,
        /// Explicit tool directories to grant read/execute access, without write access.
        #[arg(long = "tool-dir")]
        tool_dirs: Vec<std::path::PathBuf>,
        /// Target user's SID from their unelevated preview, when setup uses another account.
        #[arg(long)]
        user_sid: Option<String>,
        /// Apply the previewed grants. Requires an administrator terminal and --yes in CI.
        #[arg(long, conflicts_with = "remove")]
        apply: bool,
        /// Remove only the selected sandbox grants. Requires an administrator terminal.
        #[arg(long)]
        remove: bool,
    },
    /// Dump the canonical catalog of every check `lpm doctor` can emit.
    ///
    /// Use `--json` for the structured form (suitable for piping into
    /// docs generators or automation). Filter with `--code <code>` for
    /// a single entry, or `--category <substring>` to scope by group.
    List {
        /// Filter by exact code match (e.g., `typescript_unavailable`).
        #[arg(long, value_parser = crate::commands::doctor::parse_catalog_code)]
        code: Option<String>,
        /// Filter by category — case-insensitive substring match
        /// against the catalog's category labels (e.g., `tunnel`,
        /// `manifest`).
        #[arg(long)]
        category: Option<String>,
    },
}
