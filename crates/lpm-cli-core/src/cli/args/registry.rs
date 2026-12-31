use super::parsers::{
    parse_npm_dist_tag, parse_stage_id, parse_stage_list_filter, parse_version_bump,
};
use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct InfoArgs {
    /// Package name. Use the full @lpm.dev/owner.package name for LPM packages.
    /// Bare and other scoped names use npm or .npmrc routing, for example react.
    pub(crate) package: String,

    /// Select an exact version, dist-tag, or semantic-version range instead of the default.
    #[arg(long = "version")]
    pub(crate) package_version: Option<String>,

    /// Run as if started in this directory (for `.npmrc` discovery).
    #[arg(long, value_name = "DIR")]
    pub(crate) cwd: Option<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct SearchArgs {
    /// Search query.
    pub(crate) query: String,

    /// Maximum results (1-20).
    #[arg(long, default_value = "20", value_parser = clap::value_parser!(u32).range(1..=20))]
    pub(crate) limit: u32,

    /// Run as if started in this directory (for `.npmrc` discovery).
    #[arg(long, value_name = "DIR")]
    pub(crate) cwd: Option<std::path::PathBuf>,
}

#[derive(Args)]
pub(crate) struct QualityArgs {
    /// Package name (e.g., owner.package)
    pub(crate) package: String,
}

#[derive(Args)]
pub(crate) struct DownloadArgs {
    /// Package name. Use the full @lpm.dev/owner.package name for LPM packages.
    /// Bare and other scoped names use npm or .npmrc routing, for example react.
    pub(crate) package: String,

    /// Version to download (default: latest).
    #[arg(long = "version")]
    pub(crate) package_version: Option<String>,

    /// Directory to extract into (default: current directory).
    #[arg(long, short)]
    pub(crate) output: Option<String>,

    /// Proceed even when the registry returns no integrity hash
    /// for the tarball. By default `lpm download` refuses to
    /// extract an unverified tarball — the command is documented
    /// for audit use, where silently accepting bytes without an
    /// SRI defeats the purpose. Use this flag for sources
    /// (legacy mirrors, GitHub release assets) that genuinely
    /// don't ship integrity, accepting that you take on the
    /// verification burden yourself.
    #[arg(long = "allow-unverified")]
    pub(crate) allow_unverified: bool,
}

#[derive(Args)]
pub(crate) struct PublishArgs {
    /// Preview without uploading.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Prepare and validate locally without publishing: pack files, validate skills and provenance files, run quality checks, and scan for secrets.
    #[arg(long)]
    pub(crate) check: bool,

    /// Wait for an LPM upload to become available, and say why if it doesn't.
    #[arg(long, conflicts_with_all = ["dry_run", "check"])]
    pub(crate) wait: bool,

    /// Maximum time to wait for LPM publication, in seconds.
    #[arg(
        long = "wait-timeout",
        value_name = "SECONDS",
        requires = "wait",
        value_parser = clap::value_parser!(u64).range(10..=3600)
    )]
    pub(crate) wait_timeout: Option<u64>,

    /// Six-digit authenticator code for an MFA-protected LPM publish.
    #[arg(long, value_name = "CODE")]
    pub(crate) otp: Option<String>,

    /// Skip confirmation prompt.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Do not run package publish lifecycle scripts.
    #[arg(long = "ignore-scripts")]
    pub(crate) ignore_scripts: bool,

    /// Generate and require Sigstore provenance (CI with OIDC only). Fails if provenance cannot be produced.
    #[arg(long, conflicts_with_all = ["no_provenance", "provenance_file"])]
    pub(crate) provenance: bool,

    /// Disable provenance even when npm config enables it.
    #[arg(long = "no-provenance", conflicts_with_all = ["provenance", "provenance_file"])]
    pub(crate) no_provenance: bool,

    /// Attach a pre-generated Sigstore provenance bundle.
    #[arg(
        long = "provenance-file",
        value_name = "PATH",
        conflicts_with_all = ["no_provenance", "lpm"]
    )]
    pub(crate) provenance_file: Option<std::path::PathBuf>,

    /// Minimum quality score required to publish (0-100).
    #[arg(long, value_parser = clap::value_parser!(u32).range(..=100))]
    pub(crate) min_score: Option<u32>,

    /// Skip pre-publish secret scanning (not recommended).
    #[arg(long)]
    pub(crate) allow_secrets: bool,

    /// Allow publishing packages with raw executable TypeScript entrypoints.
    #[arg(long = "allow-ts-exports")]
    pub(crate) allow_ts_exports: bool,

    /// Publish to npm registry.
    #[arg(long)]
    pub(crate) npm: bool,

    /// Publish to LPM registry (default if no other registry specified).
    #[arg(long)]
    pub(crate) lpm: bool,

    /// Publish to GitHub Packages.
    #[arg(long)]
    pub(crate) github: bool,

    /// Publish to GitLab Packages (requires publish.gitlab.projectId in lpm.json).
    #[arg(long)]
    pub(crate) gitlab: bool,

    /// Publish to a custom npm-compatible registry.
    #[arg(long = "publish-registry", value_name = "URL")]
    pub(crate) publish_registry: Option<String>,

    /// Access level for npm-compatible registries ("public" or "restricted").
    #[arg(long, value_parser = ["public", "restricted"])]
    pub(crate) access: Option<String>,
}

#[derive(Args)]
pub(crate) struct VersionArgs {
    /// Version bump: patch, minor, major, prepatch, preminor, premajor, prerelease, or an exact version.
    #[arg(value_parser = parse_version_bump, required_unless_present = "abort")]
    pub(crate) bump: Option<lpm_semver::VersionBump>,

    /// Drop a pending interrupted version/release journal while keeping current files.
    #[arg(
        long,
        conflicts_with_all = ["bump", "dry_run", "no_git_tag_version", "tag_prefix", "message"]
    )]
    pub(crate) abort: bool,

    /// Preview the plan without writing files, committing, or tagging.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Update package.json without creating a git commit or tag.
    #[arg(long = "no-git-tag-version")]
    pub(crate) no_git_tag_version: bool,

    /// Prefix for the created git tag.
    #[arg(long = "tag-prefix", default_value = "v")]
    pub(crate) tag_prefix: String,

    /// Commit message. `%s` is replaced with the new version.
    #[arg(long, short = 'm')]
    pub(crate) message: Option<String>,
}

#[derive(Args)]
pub(crate) struct StageArgs {
    #[command(subcommand)]
    pub(crate) command: StageCommands,
}

#[derive(Args)]
#[command(
    after_help = "Pass --token <TOKEN> to store an explicit token for npm, GitHub Packages, GitLab Packages, a custom registry, Socket, or Vercel.",
    group(
        clap::ArgGroup::new("login_target")
            .args(["npm", "github", "gitlab", "login_registry", "socket", "vercel"])
            .multiple(false)
    ),
    group(
        clap::ArgGroup::new("environment_import_target")
            .args(["github", "gitlab"])
            .multiple(false)
    )
)]
pub(crate) struct LoginArgs {
    /// Log in to npm registry with npm web auth.
    #[arg(long)]
    pub(crate) npm: bool,

    /// Use GitHub CLI auth or store an explicit GitHub Packages token.
    #[arg(long)]
    pub(crate) github: bool,

    /// Use GitLab CLI auth or store an explicit GitLab Packages token.
    #[arg(long)]
    pub(crate) gitlab: bool,

    /// Log in to a custom npm-compatible registry.
    #[arg(
        long = "login-registry",
        value_name = "URL",
        allow_hyphen_values = true,
        value_parser = crate::commands::third_party_login::LoginRegistryArg
    )]
    pub(crate) login_registry: Option<crate::commands::third_party_login::LoginRegistryUrl>,

    /// Store a Socket.dev API token for the Socket.dev firewall and the
    /// dependency-skills check. Turn either check on with `lpm config socket`.
    #[arg(long)]
    pub(crate) socket: bool,

    /// Store a Vercel access token for the `vercel` remote cache provider.
    #[arg(long)]
    pub(crate) vercel: bool,

    /// Save GITHUB_TOKEN or GITLAB_TOKEN to secure storage.
    #[arg(long, conflicts_with = "token", requires = "environment_import_target")]
    pub(crate) save_env_token: bool,
}

#[derive(Args)]
pub(crate) struct LogoutArgs {
    /// Also revoke browser pairings and the current refresh-backed LPM.dev CLI session.
    #[arg(long)]
    pub(crate) revoke: bool,

    /// Log out from npm registry.
    #[arg(long)]
    pub(crate) npm: bool,

    /// Log out from GitHub Packages.
    #[arg(long)]
    pub(crate) github: bool,

    /// Log out from GitLab Packages.
    #[arg(long)]
    pub(crate) gitlab: bool,

    /// Remove the stored Socket.dev API token. Socket.dev settings stay as they are.
    #[arg(long)]
    pub(crate) socket: bool,

    /// Remove the stored Vercel login, after trying to revoke a browser login at Vercel.
    #[arg(long)]
    pub(crate) vercel: bool,

    /// Log out from all registries (LPM + npm + GitHub + GitLab + custom), Socket and Vercel.
    #[arg(long)]
    pub(crate) all: bool,

    /// Log out from a custom npm-compatible registry.
    #[arg(long = "logout-registry", value_name = "URL")]
    pub(crate) logout_registry: Option<String>,
}

#[derive(Args)]
pub(crate) struct TokenRotateArgs {
    /// Six-digit authenticator code for an MFA-protected token.
    #[arg(long, value_name = "CODE")]
    pub(crate) otp: Option<String>,
}

#[derive(Args)]
pub(crate) struct UnpublishArgs {
    /// The version to unpublish, as @lpm.dev/owner.package@1.2.3.
    #[arg(value_name = "PACKAGE@VERSION")]
    pub(crate) target: String,

    /// Six-digit authenticator code, instead of approving in the browser or typing it when asked.
    #[arg(long, value_name = "CODE")]
    pub(crate) otp: Option<String>,

    /// Unpublish without asking first. Required with --json or without a terminal.
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct DeprecateArgs {
    /// @lpm.dev/owner.package for every version, or @lpm.dev/owner.package@1.2.3 for one.
    #[arg(value_name = "PACKAGE[@VERSION]")]
    pub(crate) target: String,

    /// What installs of it show, up to 500 characters.
    #[arg(value_parser = crate::commands::deprecate::parse_message)]
    pub(crate) message: String,

    /// Six-digit authenticator code, instead of approving in the browser or typing it when asked.
    #[arg(long, value_name = "CODE")]
    pub(crate) otp: Option<String>,
}

#[derive(Args)]
pub(crate) struct UndeprecateArgs {
    /// @lpm.dev/owner.package for every version, or @lpm.dev/owner.package@1.2.3 for one.
    #[arg(value_name = "PACKAGE[@VERSION]")]
    pub(crate) target: String,

    /// Six-digit authenticator code, instead of approving in the browser or typing it when asked.
    #[arg(long, value_name = "CODE")]
    pub(crate) otp: Option<String>,
}

#[derive(Args)]
pub(crate) struct SetupArgs {
    #[command(subcommand)]
    pub(crate) action: SetupAction,
}

#[derive(Args)]
pub(crate) struct SwiftRegistryArgs {
    /// Rewrite the registry's pinned signing roots even when they already match.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Subcommand)]
pub(crate) enum StageCommands {
    /// Stage the current package on the npm registry.
    Publish {
        /// npm dist-tag for the staged version.
        #[arg(long, value_parser = parse_npm_dist_tag)]
        tag: Option<String>,

        /// npm package access.
        #[arg(long, value_parser = ["public", "restricted"])]
        access: Option<String>,

        /// Preview without uploading.
        #[arg(long)]
        dry_run: bool,

        /// Generate and require Sigstore provenance.
        #[arg(long, conflicts_with_all = ["no_provenance", "provenance_file"])]
        provenance: bool,

        /// Disable provenance even when npm config enables it.
        #[arg(long = "no-provenance", conflicts_with_all = ["provenance", "provenance_file"])]
        no_provenance: bool,

        /// Attach a pre-generated Sigstore provenance bundle.
        #[arg(
            long = "provenance-file",
            value_name = "PATH",
            conflicts_with = "no_provenance"
        )]
        provenance_file: Option<std::path::PathBuf>,

        /// Minimum quality score required to stage (0-100).
        #[arg(long, value_parser = clap::value_parser!(u32).range(..=100))]
        min_score: Option<u32>,

        /// Skip pre-publish secret scanning.
        #[arg(long)]
        allow_secrets: bool,

        /// Allow publishing packages with raw executable TypeScript entrypoints.
        #[arg(long = "allow-ts-exports")]
        allow_ts_exports: bool,

        /// Skip confirmation prompt.
        #[arg(long, short = 'y')]
        yes: bool,

        /// Do not run package pack lifecycle scripts.
        #[arg(long = "ignore-scripts")]
        ignore_scripts: bool,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },

    /// List staged npm package versions.
    List {
        /// Optional package-name filter.
        #[arg(value_parser = parse_stage_list_filter)]
        package: Option<String>,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },

    /// View one staged npm package version.
    View {
        /// Staged package UUID.
        #[arg(value_parser = parse_stage_id)]
        stage_id: crate::commands::npm_stage::StageId,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },

    /// Approve a staged npm package version.
    Approve {
        /// Staged package UUID.
        #[arg(value_parser = parse_stage_id)]
        stage_id: crate::commands::npm_stage::StageId,

        /// One-time password for npm 2FA.
        #[arg(long)]
        otp: Option<String>,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },

    /// Reject a staged npm package version.
    Reject {
        /// Staged package UUID.
        #[arg(value_parser = parse_stage_id)]
        stage_id: crate::commands::npm_stage::StageId,

        /// One-time password for npm 2FA.
        #[arg(long)]
        otp: Option<String>,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },

    /// Download a staged npm package tarball for inspection.
    Download {
        /// Staged package UUID.
        #[arg(value_parser = parse_stage_id)]
        stage_id: crate::commands::npm_stage::StageId,

        /// Override the npm registry URL.
        #[arg(
            long = "npm-registry",
            value_name = "URL",
            value_parser = crate::commands::npm_stage::NpmStageRegistryArg
        )]
        npm_registry: Option<String>,
    },
}

/// Subcommands of `lpm setup`.
#[derive(Subcommand)]
pub(crate) enum SetupAction {
    /// Generate `.npmrc` for CI/CD.
    Ci {
        /// Setup target: npmrc, github-actions, gitlab, vercel.
        #[arg(required = true, value_parser = crate::commands::setup::ci_target_parser())]
        target: Option<String>,

        /// Environment name for workflow snippets (default: production; for
        /// vercel, each build's own deployment environment).
        #[arg(long, value_parser = crate::commands::setup::parse_ci_environment)]
        env: Option<String>,

        /// Override the registry URL for `.npmrc` (default: current `--registry` or `LPM_REGISTRY_URL`).
        #[arg(short = 'r', long, value_parser = crate::commands::npmrc::SetupRegistryArg)]
        registry: Option<String>,

        /// Use OIDC token exchange instead of stored token.
        #[arg(long)]
        oidc: bool,
    },

    /// Generate a read-only `.npmrc` token for local development.
    Local {
        /// Token validity in days (default: 30).
        #[arg(
            short = 'd',
            long,
            default_value = "30",
            value_parser = clap::value_parser!(u32).range(1..=90)
        )]
        days: u32,
    },
}
