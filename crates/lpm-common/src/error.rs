use miette::Diagnostic;
use serde::Serialize;
use std::fmt;
use thiserror::Error;

fn resolution_error_help(context: &ResolutionErrorContext) -> &'static str {
    if context.kind == ResolutionFailureKind::FetchFailed {
        let lower = context.reason.to_ascii_lowercase();
        if lower.contains("not found") || lower.contains("404") || lower.contains("no such package")
        {
            if context.package.starts_with("@lpm.dev/") {
                return "Check the package name and version. If this is a private package, run `lpm login` or set `LPM_TOKEN`.";
            }
            if context.package.starts_with('@') {
                return "Check the package name and version. If this is a private package, you may need permission or a valid token (run `lpm login --npm`, set `NPM_TOKEN`, or configure `.npmrc`).";
            }
            return "Check the package name and version.";
        }
        if lower.contains("proxy error")
            || lower.contains("proxy authentication")
            || lower.contains("proxy connect")
            || lower.contains("via proxy")
            || lower.contains("upstream proxy")
            || lower.contains("proxy returned")
            || lower.contains("blocked by firewall")
            || lower.contains("corporate firewall")
            || lower.contains("login page")
            || lower.contains("captive portal")
            || lower.contains("returned html")
            || lower.contains("returned an html")
            || lower.contains("html page")
            || lower.contains("text/html")
            || lower.contains("<html")
            || lower.contains("<!doctype html")
            || lower.contains("registry mirror")
            || lower.contains("unexpected eof")
            || lower.contains("eof while parsing")
            || lower.contains("truncated")
            || lower.contains("timed out")
            || lower.contains("connection refused")
            || lower.contains("connection reset")
            || lower.contains("connection closed")
            || lower.contains("connection aborted")
            || lower.contains("failed to connect")
            || lower.contains("unable to connect")
            || lower.contains("error sending request")
            || lower.contains("dns error")
            || lower.contains("failed to lookup address")
            || lower.contains("name resolution")
            || lower.contains("no such host")
            || lower.contains("could not resolve host")
            || lower.contains("invalid json")
            || lower.contains("empty response")
            || lower.contains("empty metadata")
            || lower.contains("missing required")
            || lower.contains("network error")
        {
            return "Check your network connection, proxy, captive portal, or registry URL (.npmrc / --registry), then retry.";
        }
    }
    "Update the requested version range, change the package that requires it, or add an override if you intentionally want to force a compatible version."
}

fn store_error_help(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    let permission_code = if cfg!(windows) {
        lower.contains("os error 5)") || lower.contains("os error 19)")
    } else {
        lower.contains("os error 1)")
            || lower.contains("os error 13)")
            || lower.contains("os error 30)")
    };
    if lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("access is denied")
        || lower.contains("read-only file system")
        || permission_code
    {
        return "Check file and directory permissions on the target path (for example, `node_modules` or `~/.lpm/store`) and retry.";
    }
    let space_code = if cfg!(windows) {
        lower.contains("os error 112)")
    } else if cfg!(target_os = "macos") {
        lower.contains("os error 28)") || lower.contains("os error 69)")
    } else {
        lower.contains("os error 28)") || lower.contains("os error 122)")
    };
    if lower.contains("no space left on device")
        || lower.contains("disk quota exceeded")
        || lower.contains("disc quota exceeded")
        || lower.contains("not enough space on the disk")
        || space_code
    {
        return "Free disk space on the target filesystem and retry.";
    }
    "The global package store at ~/.lpm/store may be corrupted or missing entries. Run `lpm store verify --deep` to inspect it, `lpm install --force` to repair a project, or `lpm store clean` to wipe and rebuild the store."
}

/// Machine-readable category for a dependency resolution failure.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionFailureKind {
    /// No published version satisfied the declared semver range.
    NoMatchingVersion,
    /// Matching versions exist but are incompatible with the current platform.
    PlatformIncompatible,
    /// A resolver policy such as minimum release age or trust policy rejected the candidate.
    PolicyBlocked,
    /// The registry metadata for a required package could not be fetched.
    FetchFailed,
    /// The resolver proved that no compatible dependency graph exists.
    NoSolution,
    /// Required peer ranges could not be reconciled.
    PeerConflict,
}

impl ResolutionFailureKind {
    /// Stable string used in JSON error envelopes.
    pub fn as_str(self) -> &'static str {
        match self {
            ResolutionFailureKind::NoMatchingVersion => "no_matching_version",
            ResolutionFailureKind::PlatformIncompatible => "platform_incompatible",
            ResolutionFailureKind::PolicyBlocked => "policy_blocked",
            ResolutionFailureKind::FetchFailed => "fetch_failed",
            ResolutionFailureKind::NoSolution => "no_solution",
            ResolutionFailureKind::PeerConflict => "peer_conflict",
        }
    }
}

impl fmt::Display for ResolutionFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured context for an install-time dependency resolution failure.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct ResolutionErrorContext {
    /// Canonical package name that could not be resolved.
    pub package: String,
    /// Declared range or version request.
    pub requested: String,
    /// Local dependency key from the requiring manifest. Differs from `package` for aliases.
    pub dependency: String,
    /// Package or project root that declared the request.
    pub required_by: Option<String>,
    /// Stable machine-readable failure category.
    pub kind: ResolutionFailureKind,
    /// Human-readable cause, already specific to the failed edge.
    pub reason: String,
    /// Number of versions present in metadata when known.
    pub available_versions: Option<usize>,
    /// Newest version present in metadata when known.
    pub newest_version: Option<String>,
    /// Solver derivation for no-solution cases when available.
    pub derivation: Option<String>,
}

impl ResolutionErrorContext {
    /// Render the canonical `package@range` request.
    pub fn package_request(&self) -> String {
        if self.requested.is_empty() || self.requested == "*" {
            self.package.clone()
        } else {
            format!("{}@{}", self.package, self.requested)
        }
    }

    /// Compact summary of known published versions for human output.
    pub fn available_summary(&self) -> Option<String> {
        let count = self.available_versions?;
        let noun = if count == 1 { "version" } else { "versions" };
        match self.newest_version.as_deref() {
            Some(newest) => Some(format!("{count} {noun}, newest {newest}")),
            None => Some(format!("{count} {noun}")),
        }
    }
}

impl fmt::Display for ResolutionErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.required_by.as_deref() {
            Some(required_by) => write!(
                f,
                "failed to resolve {} required by {required_by}: {}",
                self.package_request(),
                self.reason
            ),
            None => write!(
                f,
                "failed to resolve {}: {}",
                self.package_request(),
                self.reason
            ),
        }
    }
}

/// Whether an unavailable artifact came from a committed lockfile pin or from
/// the current mutable resolution.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactUnavailableKind {
    Pinned,
    Selected,
}

/// Structured context for an install-time artifact that cannot be retrieved
/// without changing the selected package contract.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct ArtifactUnavailableErrorContext {
    pub package: String,
    pub version: String,
    pub source: String,
    pub kind: ArtifactUnavailableKind,
    pub lockfiles_preserved: bool,
    pub suggested_command: Option<String>,
}

impl ArtifactUnavailableErrorContext {
    pub fn package_request(&self) -> String {
        format!("{}@{}", self.package, self.version)
    }
}

/// The engine a project requires and the version that ran, for an
/// `engines` constraint the install or run refused.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EngineMismatchErrorContext {
    pub engine: String,
    pub required: String,
    pub actual: String,
    pub from: String,
}

/// A security weakening that needs explicit approval, with the scopes and the
/// command that grants it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SecurityApprovalRequiredErrorContext {
    pub message: String,
    pub requested_scopes: Vec<String>,
    pub project_root: Option<String>,
    pub suggested_command: Option<String>,
}

/// A request denied by an administrator-owned managed security policy.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ManagedPolicyDeniedContext {
    pub message: String,
    pub policy_path: String,
    pub control: String,
    pub enforced: String,
    pub requested: String,
    pub source: Option<String>,
    pub findings: Vec<TyposquatErrorFinding>,
    pub suggested_command: Option<String>,
}

/// A release-age check that failed closed because the registry omitted publish timestamps.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ReleaseAgeUnverifiableContext {
    pub package: String,
    pub version: String,
    pub registry_url: String,
    pub registry_host: String,
    pub reason: String,
    pub allowed_opt_out: String,
    pub managed: bool,
}

/// Where an LPM Firewall block came from: the verdict check LPM CLI runs
/// before downloading, or the registry refusing a download itself.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum NpmFirewallBlockSource {
    Preflight,
    Registry,
}

impl NpmFirewallBlockSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Registry => "registry",
        }
    }
}

/// One package version the LPM Firewall blocked, with the decision a support
/// request can name.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NpmFirewallBlockedPackage {
    pub name: String,
    pub version: Option<String>,
    pub verdict: String,
    pub reason: String,
    pub decision_id: Option<String>,
    pub match_source: Option<String>,
    pub policy_group: Option<String>,
    pub summary: Option<String>,
    pub report_url: Option<String>,
    /// `policy`, `unscanned`, `malware` or `server_review`, for preflight
    /// blocks.
    pub block_class: Option<String>,
    /// Whether `lpm firewall bypass add name@version` can lift this block.
    pub bypassable: bool,
}

/// A blocked version a bypass rule let through.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NpmFirewallBypassedPackage {
    pub name: String,
    pub version: String,
    pub rule: String,
}

impl NpmFirewallBlockedPackage {
    /// `name@version`, or the name alone when the version is unknown.
    pub fn coordinate(&self) -> String {
        match &self.version {
            Some(version) => format!("{}@{version}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Structured context for the packages the LPM Firewall blocked.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NpmFirewallBlockedErrorContext {
    pub source: NpmFirewallBlockSource,
    pub packages: Vec<NpmFirewallBlockedPackage>,
    /// Blocks the verdict summary counted without a decision row naming the
    /// package.
    pub unattributed_count: u64,
    /// Why some packages went unchecked after these blocks were found.
    pub unchecked_reason: Option<String>,
    /// Blocked versions that bypass rules let through in the same command.
    pub bypassed: Vec<NpmFirewallBypassedPackage>,
    /// The command that allows every bypassable package, for a person to run.
    pub bypass_command: Option<String>,
    /// Why no bypass rule can lift these blocks here, such as a managed
    /// policy owning the firewall.
    pub bypass_unavailable_reason: Option<String>,
}

impl NpmFirewallBlockedErrorContext {
    pub fn registry(package: NpmFirewallBlockedPackage) -> Self {
        Self {
            source: NpmFirewallBlockSource::Registry,
            packages: vec![package],
            unattributed_count: 0,
            unchecked_reason: None,
            bypassed: Vec::new(),
            bypass_command: None,
            bypass_unavailable_reason: None,
        }
    }

    pub fn blocked_count(&self) -> u64 {
        (self.packages.len() as u64).saturating_add(self.unattributed_count)
    }
}

/// One npm package version the Socket.dev firewall blocked: the
/// organization's Socket.dev security policy acts with `error` on its alerts.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SocketFirewallBlockedPackage {
    pub name: String,
    pub version: String,
    /// The alert types the policy blocks, such as `malware`.
    pub alerts: Vec<String>,
}

impl SocketFirewallBlockedPackage {
    /// `name@version`.
    pub fn coordinate(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    /// The version's page on socket.dev.
    pub fn report_url(&self) -> String {
        format!(
            "https://socket.dev/npm/package/{}/overview/{}",
            self.name, self.version
        )
    }
}

/// The packages the Socket.dev firewall blocked.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SocketFirewallBlockedErrorContext {
    pub packages: Vec<SocketFirewallBlockedPackage>,
}

impl fmt::Display for SocketFirewallBlockedErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.packages.len();
        write!(
            f,
            "{count} {} blocked by Socket.dev Firewall",
            if count == 1 { "package" } else { "packages" }
        )
    }
}

impl fmt::Display for NpmFirewallBlockedErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let (NpmFirewallBlockSource::Registry, [package]) =
            (self.source, self.packages.as_slice())
        {
            return write!(
                f,
                "LPM firewall blocked {} (verdict: {}): {}",
                package.coordinate(),
                package.verdict,
                package.reason
            );
        }
        let count = self.blocked_count();
        write!(
            f,
            "{count} {} blocked by LPM Firewall",
            if count == 1 { "package" } else { "packages" }
        )
    }
}

impl fmt::Display for ArtifactUnavailableErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let private_hint = if self.package.starts_with('@')
            && !self.package.starts_with("@lpm.dev/")
        {
            ". If this is a private package, run `lpm login --npm`, set `NPM_TOKEN`, or configure `.npmrc`"
        } else {
            ""
        };
        match self.kind {
            ArtifactUnavailableKind::Pinned => {
                write!(
                    f,
                    "pinned artifact {} is unavailable from {}; the lpm.lock pin was preserved. ",
                    self.package_request(),
                    self.source,
                )?;
                if let Some(command) = self.suggested_command.as_deref() {
                    write!(
                        f,
                        "Changing the pin requires `{command}` in a mutable development \
                         environment, followed by committing the updated lockfiles. Frozen and \
                         `lpm ci` installs will continue to fail until that explicit update is \
                         committed{private_hint}"
                    )
                } else {
                    write!(
                        f,
                        "No direct package.json dependency key is available for this artifact, so \
                         restore it or update its owning direct dependency or an override in a \
                         mutable development environment, then commit the updated lockfiles. \
                         Frozen and `lpm ci` installs will continue to fail until the artifact is \
                         restored or that explicit update is committed{private_hint}"
                    )
                }
            }
            ArtifactUnavailableKind::Selected => {
                if self.lockfiles_preserved {
                    write!(
                        f,
                        "selected artifact {} is unavailable from {}; the existing lpm.lock was preserved \
                         and no new lockfile was written{private_hint}",
                        self.package_request(),
                        self.source,
                    )
                } else {
                    write!(
                        f,
                        "selected artifact {} is unavailable from {}; no lockfile was written{private_hint}",
                        self.package_request(),
                        self.source,
                    )
                }
            }
        }
    }
}

/// One suspicious package name detected before it enters a project.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct TyposquatErrorFinding {
    /// Package name requested by the user or declared directly in package.json.
    pub package: String,
    /// Popular package name the requested name resembles.
    pub similar_to: String,
    /// Stable machine-readable typo technique.
    pub technique: String,
    /// Where the direct dependency came from.
    pub source: String,
}

/// Structured context for a typosquatting policy refusal.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct TyposquatErrorContext {
    /// Suspicious direct dependencies that were not allow-listed.
    pub findings: Vec<TyposquatErrorFinding>,
    /// Project policy file the user can commit for an intentional exception.
    pub config_path: String,
    /// TOML snippet showing the committed allow-list shape.
    pub allow_example: String,
    /// Safer command when a single CLI package arg has an obvious intended target.
    pub suggested_command: Option<String>,
    /// Whether an interactive user declined the typosquat prompt.
    #[serde(skip)]
    pub cancelled: bool,
}

impl TyposquatErrorContext {
    /// First finding, used by compact human summaries.
    pub fn primary(&self) -> Option<&TyposquatErrorFinding> {
        self.findings.first()
    }
}

impl fmt::Display for TyposquatErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.findings.as_slice() {
            [] => f.write_str("suspicious package name"),
            [finding] => write!(
                f,
                "suspicious package name '{}' looks like '{}'",
                finding.package, finding.similar_to
            ),
            findings => write!(f, "{} suspicious package names", findings.len()),
        }
    }
}

/// Structured error context for secret-hiding refusals (`env_hidden.*`).
///
/// Carries only non-secret identifiers (`key`, `stage`, `target`), never a
/// secret value or a URL containing credentials.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EnvHiddenErrorContext {
    pub code: &'static str,
    pub message: String,
    pub key: Option<String>,
    pub stage: Option<String>,
    pub target: Option<String>,
}

impl fmt::Display for EnvHiddenErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Stable error code when a reveal command targets a hidden value.
pub const ENV_HIDDEN_REVEAL_UNAVAILABLE: &str = "env_hidden.reveal_unavailable";
/// Canonical user-facing message for [`ENV_HIDDEN_REVEAL_UNAVAILABLE`].
pub const ENV_HIDDEN_REVEAL_UNAVAILABLE_MESSAGE: &str =
    "This value stays in LPM Vault. Open LPM Vault to see it.";

/// Stable error code when an outbound send targets an unapproved destination.
pub const ENV_HIDDEN_DESTINATION_NOT_APPROVED: &str = "env_hidden.destination_not_approved";
/// Canonical user-facing message for [`ENV_HIDDEN_DESTINATION_NOT_APPROVED`].
pub const ENV_HIDDEN_DESTINATION_NOT_APPROVED_MESSAGE: &str =
    "Approve this destination in LPM Vault.";

/// Stable error code when `env print` / `env export` omits a required key.
pub const ENV_HIDDEN_REQUIRED_KEY_HIDDEN: &str = "env_hidden.required_key_hidden";

/// Stable error code when a command would weaken secret hiding (e.g. writing to
/// a converted key, copying a hidden key over a public one, or pairing a
/// browser without a Vault pairing allowance).
pub const ENV_HIDDEN_WEAKEN_REFUSED: &str = "env_hidden.weaken_refused";

/// Structured error context for LPM Vault Agent / broker failures (`env_broker.*`).
///
/// Carries only non-secret identifiers (`key`, `stage`, `target`,
/// `retry_after_secs`), never a secret value or credential URL.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EnvBrokerErrorContext {
    pub code: &'static str,
    pub message: String,
    pub key: Option<String>,
    pub stage: Option<String>,
    pub target: Option<String>,
    pub retry_after_secs: Option<u64>,
}

impl fmt::Display for EnvBrokerErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

pub const ENV_BROKER_HELPER_OFF: &str = "env_broker.helper_off";
pub const ENV_BROKER_HELPER_INCOMPATIBLE: &str = "env_broker.helper_incompatible";
pub const ENV_BROKER_HELPER_UNRESPONSIVE: &str = "env_broker.helper_unresponsive";
pub const ENV_BROKER_HELPER_IMPOSTOR: &str = "env_broker.helper_impostor";
pub const ENV_BROKER_CLIENT_UNSUPPORTED: &str = "env_broker.client_unsupported";
pub const ENV_BROKER_SANDBOX_DETECTED: &str = "env_broker.sandbox_detected";
pub const ENV_BROKER_SESSION_REFUSED: &str = "env_broker.session_refused";
pub const ENV_BROKER_APPROVAL_UNAVAILABLE: &str = "env_broker.approval_unavailable";
pub const ENV_BROKER_APPROVAL_DECLINED: &str = "env_broker.approval_declined";
pub const ENV_BROKER_APPROVAL_CANCELLED: &str = "env_broker.approval_cancelled";
pub const ENV_BROKER_MAC_LOCKED: &str = "env_broker.mac_locked";
pub const ENV_BROKER_SCOPE_DENIED: &str = "env_broker.scope_denied";
pub const ENV_BROKER_OPERATION_FORBIDDEN: &str = "env_broker.operation_forbidden";
pub const ENV_BROKER_PORTS_EXHAUSTED: &str = "env_broker.ports_exhausted";
pub const ENV_BROKER_CREDENTIAL_HELD: &str = "env_broker.credential_held";
pub const ENV_BROKER_LOCAL_NETWORK_DENIED: &str = "env_broker.local_network_denied";
pub const ENV_BROKER_RELAY_THROTTLED: &str = "env_broker.relay_throttled";
pub const ENV_BROKER_SESSION_ENDED: &str = "env_broker.session_ended";
pub const ENV_BROKER_RESTART_REQUIRED: &str = "env_broker.restart_required";
pub const ENV_BROKER_SESSION_NOT_FOUND: &str = "env_broker.session_not_found";
pub const ENV_BROKER_RELAY_UNAVAILABLE: &str = "env_broker.relay_unavailable";

/// Stable error code when a write (`env set`, `env import`, `env override set`)
/// fails `envSchema` validation before persistence.
pub const ENV_WRITE_VALIDATION_FAILED: &str = "env.write_validation_failed";
/// Stable error code when `lpm.json` or an imported schema file changed before save.
pub const ENV_SOURCE_CHANGED: &str = "env.source_changed";
/// Stable error code when stored vault values changed before save.
pub const ENV_PAYLOAD_CHANGED: &str = "env.payload_changed";

/// A single value-free validation problem blocking a write.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct EnvWriteValidationProblem {
    pub key: String,
    pub environment: String,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub personal_override: bool,
}

/// Structured value-free context for write-time env validation rejections.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EnvWriteValidationErrorContext {
    pub code: &'static str,
    pub environment: String,
    pub message: String,
    pub personal_override: bool,
    pub problems: Vec<EnvWriteValidationProblem>,
}

impl fmt::Display for EnvWriteValidationErrorContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Structured context when a requested environment or configured env file is missing.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct EnvNotFoundContext {
    pub requested: String,
    pub available: Vec<String>,
    pub did_you_mean: Option<String>,
    pub missing_file: Option<String>,
    pub config_key: Option<String>,
    pub allow_missing_env_hint: bool,
    pub message: String,
}

impl fmt::Display for EnvNotFoundContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Structured context when `lpm fmt` finds a Prettier configuration without an Oxfmt config.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FmtPrettierConfigConflictContext {
    pub prettier_config: String,
    pub message: String,
}

impl fmt::Display for FmtPrettierConfigConflictContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Debug, Clone)]
pub struct UnknownConfigKeyError {
    pub file: String,
    pub path: String,
    pub key: String,
    pub did_you_mean: Option<String>,
}

pub use lpm_env::{
    format_unknown_key_serde_error, nearest_known_config_key, parse_unknown_key_serde_error,
};

#[derive(Debug, Clone)]
pub struct InvalidCacheEnvError {
    pub path: String,
    pub pattern: String,
    pub message: String,
}
/// Top-level error type for all LPM operations.
///
/// Integrates with `miette` for rich, user-friendly error display.
/// Each variant includes a help message suggesting what to do next.
#[derive(Debug, Error, Diagnostic)]
pub enum LpmError {
    #[error("invalid package name: {0}")]
    #[diagnostic(
        code(lpm::invalid_package_name),
        help(
            "Package names follow npm's rules; LPM.dev packages are named @lpm.dev/owner.package-name."
        )
    )]
    InvalidPackageName(String),

    #[error("invalid integrity hash: {0}")]
    #[diagnostic(code(lpm::invalid_integrity))]
    InvalidIntegrity(String),

    /// Downloaded or stored bytes don't match the integrity they were
    /// pinned to. `subject` names what was checked, such as `lodash@4.17.21`,
    /// once a caller that knows it adds it with
    /// [`LpmError::with_integrity_subject`].
    #[error(
        "integrity mismatch{}: expected {expected}, got {actual}",
        integrity_subject_suffix(subject.as_deref())
    )]
    #[diagnostic(
        code(lpm::integrity_mismatch),
        help(
            "The downloaded package may be corrupted. Try again, or report this to the package owner."
        )
    )]
    IntegrityMismatch {
        subject: Option<String>,
        expected: String,
        actual: String,
    },

    #[error("invalid version: {0}")]
    #[diagnostic(
        code(lpm::invalid_version),
        help("Versions must follow semver format: MAJOR.MINOR.PATCH (e.g., 1.2.3)")
    )]
    InvalidVersion(String),

    #[error("invalid version range: {0}")]
    #[diagnostic(
        code(lpm::invalid_version_range),
        help(
            "Examples: ^1.0.0, ~1.2.3, >=1.0.0 <2.0.0, 1.x, *, or a dist-tag such as latest or next"
        )
    )]
    InvalidVersionRange(String),

    /// A package registry (LPM.dev, npm, or one a project or `.npmrc`
    /// names) refused a request in a way no status code describes, sent an
    /// answer LPM can't use, or broke its protocol.
    #[error("registry error: {0}")]
    #[diagnostic(code(lpm::registry))]
    Registry(String),

    #[error("cannot install {package}@{version}: {reason}")]
    #[diagnostic(code(lpm::package_install_denied))]
    PackageInstallDenied {
        package: String,
        version: String,
        reason: String,
    },

    #[error("publication unavailable: {0}")]
    #[diagnostic(code(lpm::publication_unavailable))]
    PublicationUnavailable(String),

    #[error("packages were installed, but Pool attribution could not be confirmed: {reason}")]
    #[diagnostic(code(lpm::pool_attribution_unconfirmed), help("{retry}"))]
    PoolAttributionUnconfirmed {
        reason: String,
        retry: PoolAttributionRetry,
    },

    #[error("{0}")]
    #[diagnostic(
        code(lpm::resolution_failed),
        help("{}", resolution_error_help(.0))
    )]
    Resolution(Box<ResolutionErrorContext>),

    #[error("{0}")]
    #[diagnostic(
        code(lpm::typosquat_suspected),
        help(
            "Install the intended package name, or commit a policy.typosquat allow-list entry with a reason if this name is intentional."
        )
    )]
    TyposquatSuspected(Box<TyposquatErrorContext>),

    #[error("peer dependency check failed: {0}")]
    #[diagnostic(
        code(lpm::peer_dependency),
        help(
            "Fix the missing or incompatible peer dependencies, or pass \
             --no-strict-peer-dependencies / set strict-peer-dependencies = false \
             to return to warn-only mode."
        )
    )]
    PeerDependency(String),

    #[error("network error: {0}")]
    #[diagnostic(
        code(lpm::network),
        help(
            "Check your network connection, proxy, and registry URL (.npmrc / --registry), or try again in a moment."
        )
    )]
    Network(String),

    #[error("HTTP {status}: {message}")]
    #[diagnostic(code(lpm::http))]
    Http { status: u16, message: String },

    /// A registry's refusal of a request, with what the registry said. Its
    /// `error_code` is the one its status always had, so `--json` consumers
    /// keep matching `not_found`, `forbidden` and `http`.
    #[error("{0}")]
    #[diagnostic(code(lpm::registry_http))]
    RegistryHttp(Box<crate::RegistryHttpError>),

    #[error("authentication required")]
    #[diagnostic(
        code(lpm::auth_required),
        help("Run `lpm login` or set the LPM_TOKEN environment variable.")
    )]
    AuthRequired,

    /// A target outside LPM.dev, such as GitHub Packages, GitLab or npm,
    /// needs a credential that isn't set. The message names it.
    #[error("authentication required: {0}")]
    #[diagnostic(code(lpm::auth_required))]
    CredentialRequired(String),

    /// LPM.dev needs a credential for a package, and this CI job's OIDC
    /// identity, its way to one, couldn't be exchanged for a read token. The
    /// message says why, such as a read policy that is turned off.
    #[error(
        "authentication required: this CI job's OIDC token couldn't be exchanged for a read token: {0}"
    )]
    #[diagnostic(
        code(lpm::auth_required),
        help("Fix what the reason names, or set the LPM_TOKEN environment variable.")
    )]
    CiReadExchangeFailed(String),

    #[error("the registry rejected LPM_TOKEN; it may be expired, revoked, or invalid")]
    #[diagnostic(
        code(lpm::env_token_rejected),
        help(
            "Replace LPM_TOKEN with a valid token, or unset LPM_TOKEN to use your saved login. Your saved credentials have not been changed."
        )
    )]
    EnvTokenRejected,

    #[error("credential storage error: {0}")]
    #[diagnostic(
        code(lpm::credential_storage),
        help(
            "Check access to your OS keychain and the files under ~/.lpm. If an encrypted credential file is corrupted, back it up before replacing it, then run `lpm login`."
        )
    )]
    CredentialStorage(String),

    #[error("credential storage is locked: {0}")]
    #[diagnostic(
        code(lpm::credential_storage_locked),
        help(
            "Unlock your graphical login session and retry. On macOS, `security unlock-keychain` only unlocks the legacy login keychain and does not unlock the Data Protection Keychain. Over SSH or in CI, pass `LPM_TOKEN` (or configure headless Linux with `key-storage = \"file\"`)."
        )
    )]
    CredentialStorageLocked(String),

    #[error("LPM does not support user commands through sudo")]
    #[diagnostic(
        code(lpm::sudo_not_supported),
        help(
            "Run LPM without sudo. LPM elevates only the specific OS operation that requires administrator access. To manage root's own LPM state, use a root session with SUDO_USER unset."
        )
    )]
    SudoNotSupported,

    #[error("session expired or revoked")]
    #[diagnostic(
        code(lpm::session_expired),
        help("Run `lpm login` to re-authenticate.")
    )]
    SessionExpired,

    #[error("unsupported authentication source for `{command}`: {auth_source}")]
    #[diagnostic(
        code(lpm::unsupported_auth_source),
        help(
            "Remove the external token before you retry. Run `lpm login` to use local secure storage. In CI, rotate the token in the dashboard and update the secret store."
        )
    )]
    UnsupportedAuthSource {
        command: &'static str,
        auth_source: &'static str,
    },

    #[error("environment credential {expected} is not available for `{command}`")]
    #[diagnostic(
        code(lpm::credential_import_unavailable),
        help(
            "Set the required environment variable, or omit --save-env-token to use another available authentication source without saving it."
        )
    )]
    CredentialImportUnavailable {
        command: &'static str,
        expected: &'static str,
    },

    #[error("cannot save {auth_source} for `{command}`")]
    #[diagnostic(
        code(lpm::credential_import_rejected),
        help(
            "CI_JOB_TOKEN is short-lived and job-scoped. Use it without saving, or set GITLAB_TOKEN when you need a persistent credential."
        )
    )]
    CredentialImportRejected {
        command: &'static str,
        auth_source: &'static str,
    },

    /// The registry wants a one-time password the command can't ask for.
    /// `help` says how to give one; [`OTP_REQUIRED_HELP`] fits commands
    /// that take `--otp`.
    #[error("one-time password required for `{command}`")]
    #[diagnostic(code(lpm::otp_required), help("{help}"))]
    OtpRequired {
        command: &'static str,
        help: &'static str,
    },

    /// The registry asks for the account's second factor as a browser
    /// approval of this request: `auth_url` is where the user approves it,
    /// `done_url` where the CLI waits for the one-time token. Only a CLI
    /// that waits can use the approval, so neither is shown once this is
    /// reported. `accepts_code` and `has_passkey` say how else the account
    /// can confirm, so a command can ask for an authenticator code in the
    /// terminal when the account has no passkey to prefer.
    #[error("{action} needs your approval in the browser")]
    #[diagnostic(
        code(lpm::browser_approval_required),
        help(
            "Run the command again without `--json` to approve it in the browser with your passkey or authenticator. With an authenticator app, you can pass a 6-digit code with `--otp <CODE>` instead."
        )
    )]
    BrowserApprovalRequired {
        action: String,
        auth_url: String,
        done_url: String,
        accepts_code: bool,
        has_passkey: bool,
    },

    /// `action` needs a browser approval that this run can't wait for, as
    /// with `--json`, `--yes` or no terminal, before the registry offered
    /// one to wait for. `help` says how to run it instead.
    #[error("{action} needs your approval in the browser")]
    #[diagnostic(code(lpm::browser_approval_required), help("{help}"))]
    BrowserApprovalUnavailable { action: String, help: &'static str },

    #[error("invalid or expired one-time password for `{command}`")]
    #[diagnostic(
        code(lpm::otp_invalid),
        help(
            "Get a fresh 6-digit code from your authenticator. Then retry the command or pass the code with `--otp <CODE>`."
        )
    )]
    OtpInvalid { command: &'static str },

    /// A command that asks before it makes a change ran without a terminal
    /// to ask in, or with `--json`, and without `--yes`, and didn't make it.
    #[error("`{command}` needs `--yes` to {change} without asking")]
    #[diagnostic(code(lpm::confirmation_required), help("{help}"))]
    ConfirmationRequired {
        command: &'static str,
        /// What the command would do, as in `unpublish @lpm.dev/acme.kit@1.2.3`.
        change: String,
        /// What to check, or run instead, before passing `--yes`.
        help: &'static str,
        /// Optional complete, non-destructive `--yes` command safe for automated
        /// remediation. Always `None` for destructive or trust-gated commands.
        agent_command: Option<Box<str>>,
    },

    /// The user answered "no" at a confirmation, and the command stopped
    /// without making its change. LPM asks only in a terminal and never under
    /// `--json`, but the operating system's own prompt, such as Windows UAC
    /// for an elevated helper, can be declined in any mode, so this also
    /// reaches `--json` output.
    #[error("{0}")]
    #[diagnostic(code(lpm::confirmation_declined))]
    ConfirmationDeclined(String),

    /// An argument mistake found after parsing, wrong in any directory and on
    /// any machine. `kind` names it as the argument parser would, so a usage
    /// error reads the same whichever stage caught it.
    #[error("{message}")]
    #[diagnostic(code(lpm::usage))]
    Usage { kind: UsageKind, message: String },

    #[error("forbidden: {0}")]
    #[diagnostic(
        code(lpm::forbidden),
        help("You may not have access to this resource. Check your permissions.")
    )]
    Forbidden(String),

    #[error("{0}")]
    #[diagnostic(
        code(lpm::npm_firewall_blocked),
        help("Review the package security report or contact LPM support with the decision ID.")
    )]
    NpmFirewallBlocked(Box<NpmFirewallBlockedErrorContext>),

    #[error("{0}")]
    #[diagnostic(
        code(lpm::socket_firewall_blocked),
        help(
            "Review the alerts on socket.dev; your Socket.dev security policy decides what it blocks."
        )
    )]
    SocketFirewallBlocked(Box<SocketFirewallBlockedErrorContext>),

    #[error("LPM npm firewall access denied: {message}")]
    #[diagnostic(
        code(lpm::npm_firewall_entitlement_required),
        help("Use a Pro/org token for npm firewall checks, or set [firewall].mode = \"off\".")
    )]
    NpmFirewallEntitlementRequired {
        message: String,
        reason: Option<String>,
        entitlement_source: Option<String>,
    },

    #[error("LPM upstream npm proxy access denied: {message}")]
    #[diagnostic(
        code(lpm::upstream_proxy_entitlement_required),
        help(
            "Use a Pro/org token for standalone npm proxy usage, or route standalone npm packages directly to npm."
        )
    )]
    UpstreamProxyEntitlementRequired {
        message: String,
        reason: Option<String>,
        entitlement_source: Option<String>,
    },

    /// Something asked for doesn't exist: a package, version or file in the
    /// registry, or a script, package or file on this machine. The message
    /// names the next step, since no single hint fits all of them.
    #[error("not found: {0}")]
    #[diagnostic(code(lpm::not_found))]
    NotFound(String),

    #[error("{0}")]
    #[diagnostic(
        code(lpm::artifact_unavailable),
        help(
            "Restore the pinned artifact in the registry, or update the dependency explicitly in a mutable development environment."
        )
    )]
    ArtifactUnavailable(Box<ArtifactUnavailableErrorContext>),

    #[error("rate limited — retry after {retry_after_secs}s")]
    #[diagnostic(
        code(lpm::rate_limited),
        help("Too many requests. Wait the time it says, then run the command again.")
    )]
    RateLimited { retry_after_secs: u64 },

    /// A script, lifecycle phase, task or service command couldn't start or
    /// failed.
    #[error("script error: {0}")]
    #[diagnostic(
        code(lpm::script),
        help("Check the command in package.json scripts or lpm.json tasks.")
    )]
    Script(String),

    /// One or more dependency native/lifecycle rebuilds failed.
    #[error("dependency build error: {0}")]
    #[diagnostic(
        code(lpm::dependency_build),
        help(
            "Inspect the failing package's build output above, or run `lpm doctor` to check build toolchains and sandbox settings."
        )
    )]
    DependencyBuild(String),

    #[error("certificate error: {0}")]
    #[diagnostic(
        code(lpm::cert),
        help(
            "Run `lpm cert status` to check your certificate setup, or `lpm cert trust` to install the CA."
        )
    )]
    Cert(String),

    /// LPM CLI refused to use the LPM home, as where git could commit what
    /// it holds. The message names the fix.
    #[error("LPM home error: {0}")]
    #[diagnostic(code(lpm::lpm_home))]
    LpmHome(String),

    #[error("sandbox error: {0}")]
    #[diagnostic(
        code(lpm::sandbox),
        help("Run `lpm doctor --all` to see what the lifecycle script sandbox needs here.")
    )]
    Sandbox(String),

    #[error("tunnel error: {0}")]
    #[diagnostic(
        code(lpm::tunnel),
        help("Check your network connection. Run `lpm tunnel` to start a new tunnel session.")
    )]
    Tunnel(String),

    /// The local proxy, or the service that starts it, couldn't be set up,
    /// started or stopped. The message says what failed.
    #[error("proxy error: {0}")]
    #[diagnostic(
        code(lpm::proxy),
        help("Run `lpm proxy status` to see whether the local proxy is running.")
    )]
    Proxy(String),

    /// Scheduled cron job error with a stable machine-readable code.
    #[error("cron error: {message}")]
    #[diagnostic(code(lpm::cron))]
    Cron { code: &'static str, message: String },

    /// The relay refused a tunnel because the account can't run one, such
    /// as a plan without tunnels. Retrying doesn't help until the account changes.
    #[error("tunnel unavailable: {message} ({code})")]
    #[diagnostic(code(lpm::tunnel_access), help("{help}"))]
    TunnelAccess {
        code: String,
        message: String,
        help: String,
    },

    /// LPM.dev Registry refused to claim or release a tunnel domain, in its
    /// own words.
    #[error("tunnel domain refused: {message}")]
    #[diagnostic(code(lpm::tunnel_domain))]
    TunnelDomain {
        /// The Registry's reason, such as `reserved`, when it names one.
        reason: Option<String>,
        message: String,
    },

    #[error("store error: {0}")]
    #[diagnostic(code(lpm::store), help("{}", store_error_help(.0)))]
    Store(String),

    #[error("store object identity unverified: {0}")]
    #[diagnostic(
        code(lpm::store_object_identity_unverified),
        help(
            "Run `lpm install` online to verify the package against its source, or inspect `lpm.lock` for mismatched integrity hashes."
        )
    )]
    StoreObjectIdentityUnverified(String),

    /// LPM CLI refused to touch a project file, such as a secret file git
    /// tracks, or the project where it is, as on a drive that can't hold
    /// `node_modules`. The message names the fix.
    #[error("project file error: {0}")]
    #[diagnostic(code(lpm::project_file))]
    ProjectFile(String),

    #[error("project layout error: {0}")]
    #[diagnostic(
        code(lpm::project_layout),
        help(
            "If project `node_modules` is a symlink or directory junction, run `lpm doctor --fix`. Otherwise, replace the file with a real directory. Then run `lpm install` again."
        )
    )]
    ProjectLayout(String),

    /// Script failed with captured output (used by buffered/prefixed parallel modes
    /// to preserve output for post-failure display).
    #[error("script exited with code {code}")]
    #[diagnostic(code(lpm::script))]
    ScriptWithOutput {
        code: i32,
        stdout: String,
        stderr: String,
    },

    #[error(
        "script phase `{phase}`{} exited with code {code}",
        script_phase_package_suffix(package.as_deref().map(ScriptPackageName::as_str))
    )]
    #[diagnostic(code(lpm::script))]
    ScriptPhase {
        phase: String,
        code: i32,
        package: Option<Box<ScriptPackageName>>,
        stdout: String,
        stderr: String,
    },

    #[error("process exited with code {0}")]
    #[diagnostic(code(lpm::exit_code))]
    ExitCode(i32),

    #[error("{message}")]
    #[diagnostic(code(lpm::interrupted))]
    Interrupted { message: String, exit_code: i32 },

    #[error("stdout pipe closed")]
    #[diagnostic(code(lpm::stdout_broken_pipe))]
    StdoutBrokenPipe,

    #[error("IO error: {0}")]
    #[diagnostic(code(lpm::io))]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    #[diagnostic(code(lpm::json))]
    Json(#[from] serde_json::Error),

    #[error("task error: {0}")]
    #[diagnostic(code(lpm::task), help("Check your task configuration in lpm.json"))]
    Task(String),

    #[error("plugin error: {0}")]
    #[diagnostic(
        code(lpm::plugin),
        help("Run `lpm plugin list` to see installed plugins")
    )]
    Plugin(String),

    #[error("engine error: {0}")]
    #[diagnostic(
        code(lpm::engine),
        help(
            "Retry the command, or remove the cached engine under ~/.lpm/engines if it looks corrupted."
        )
    )]
    Engine(String),

    #[error("workspace error: {0}")]
    #[diagnostic(
        code(lpm::workspace),
        help(
            "Check your workspace configuration in package.json, pnpm-workspace.yaml, or .yarnrc.yml"
        )
    )]
    Workspace(String),

    /// `--affected` or `[ref]` could not find the requested git base ref.
    #[error("git base ref '{base_ref}' not found: {detail}")]
    #[diagnostic(
        code(lpm::affected_base_not_found),
        help(
            "Pass an existing branch, tag, or commit with `--base <ref>` (for example `--base master` or `--base origin/main`), or run `git fetch` to fetch the base ref in a shallow clone."
        )
    )]
    AffectedBaseNotFound { base_ref: String, detail: String },

    /// Active worktree focus excludes one or more requested or affected targets.
    #[error("{0}")]
    #[diagnostic(code(lpm::focus_excludes_target))]
    FocusExcludesTarget(String),

    /// A script `syncInjectedDepsAfterScripts` lists succeeded, but the
    /// copies of its member another project installs couldn't be refreshed.
    /// The message names the project and how to copy the member again.
    #[error("injected copy refresh failed: {0}")]
    #[diagnostic(code(lpm::injected_copy_refresh))]
    InjectedCopyRefresh(String),

    /// A global package couldn't be installed, linked, updated or removed.
    #[error("global package error: {0}")]
    #[diagnostic(code(lpm::global))]
    Global(String),

    /// A dependency patch couldn't be made, applied or removed.
    #[error("patch error: {0}")]
    #[diagnostic(code(lpm::patch))]
    Patch(String),

    /// `lpm dev` couldn't set up, run or tear down its own frontend,
    /// endpoints, services or state; a failing child process is `script`.
    #[error("lpm dev error: {0}")]
    #[diagnostic(code(lpm::dev))]
    Dev(String),

    /// `lpm release` or `lpm version` refused or couldn't finish the
    /// version change.
    #[error("release error: {0}")]
    #[diagnostic(code(lpm::release))]
    Release(String),

    /// `lpm migrate` couldn't translate the project from another package
    /// manager, or restore it.
    #[error("migration error: {0}")]
    #[diagnostic(code(lpm::migrate))]
    Migrate(String),

    /// `lpm deploy` refused the output directory or the selection.
    #[error("deploy error: {0}")]
    #[diagnostic(code(lpm::deploy))]
    Deploy(String),

    /// A managed Node.js or Bun runtime couldn't be resolved, downloaded,
    /// verified or installed. Plugin engines are [`LpmError::Engine`].
    #[error("runtime error: {0}")]
    #[diagnostic(code(lpm::runtime))]
    Runtime(String),

    /// `lpm audit` couldn't complete or verify its result. Findings are
    /// not errors.
    #[error("audit error: {0}")]
    #[diagnostic(code(lpm::audit))]
    Audit(String),

    /// `lpm exec`, `lpm dlx`, `lpm create` or `lpm <file>` couldn't prepare
    /// what to run.
    #[error("exec error: {0}")]
    #[diagnostic(code(lpm::exec))]
    Exec(String),

    /// `lpm.lock` is missing, unreadable, unwritable, or too old or
    /// incomplete to answer.
    #[error("lockfile error: {0}")]
    #[diagnostic(code(lpm::lockfile))]
    Lockfile(String),

    /// The project's own `package.json` can't be read, parsed or written,
    /// or one of its fields is invalid.
    #[error("package.json error: {0}")]
    #[diagnostic(code(lpm::package_json))]
    PackageJson(String),

    /// A setting LPM reads has an invalid value, or can't be read or
    /// written: `~/.lpm/config.toml`, an `LPM_*` variable, an `.npmrc`, a
    /// configured registry URL, a managed policy, or `lpm.config.json`.
    #[error("config error: {0}")]
    #[diagnostic(code(lpm::config))]
    Config(String),

    /// The system hosts file couldn't be planned, updated or cleaned.
    #[error("hosts file error: {0}")]
    #[diagnostic(code(lpm::hosts))]
    Hosts(String),

    /// `lpm ports` couldn't stop a process, or refused to.
    #[error("ports error: {0}")]
    #[diagnostic(code(lpm::ports))]
    Ports(String),

    /// `lpm sessions` couldn't find, open or show a session, or the menu
    /// couldn't start.
    #[error("sessions error: {0}")]
    #[diagnostic(code(lpm::sessions))]
    Sessions(String),

    /// `lpm sessions wait` timed out before a matching ready session appeared.
    #[error("{0}")]
    #[diagnostic(code(lpm::sessions_wait_timeout))]
    SessionsWaitTimeout(String),

    /// `lpm query` couldn't analyze every package, so its answer would be
    /// unreliable.
    #[error("query error: {0}")]
    #[diagnostic(code(lpm::query))]
    Query(String),

    /// A name on the command line matches several things, such as two
    /// versions or two artifacts of one package. The message lists the
    /// candidates to qualify it with.
    #[error("ambiguous name: {0}")]
    #[diagnostic(code(lpm::ambiguous))]
    Ambiguous(String),

    /// A bulk action refused items that each need a person's review first,
    /// as `approve-scripts --yes` does for packages outside the green tier.
    #[error("review required: {0}")]
    #[diagnostic(code(lpm::review_required))]
    ReviewRequired(String),

    /// A state LPM should never reach, such as a poisoned lock or a
    /// panicked task.
    #[error("internal error: {0}")]
    #[diagnostic(
        code(lpm::internal),
        help(
            "This is a bug in LPM. Please report it at https://github.com/lpm-dev/rust-client/issues with the command you ran."
        )
    )]
    Internal(String),

    /// LPM refused or couldn't unpack a package archive: it is over a size
    /// or entry limit, isn't gzip, has unsafe or colliding paths, or its
    /// extraction directory changed while it was written.
    #[error("archive error: {0}")]
    #[diagnostic(code(lpm::archive))]
    Archive(String),

    /// A `file:`, `link:`, Git, GitHub or tarball-URL dependency can't be
    /// read, resolved or used.
    #[error("dependency source error: {0}")]
    #[diagnostic(code(lpm::dependency_source))]
    DependencySource(String),

    /// `lpm add` or `lpm remove` refused or couldn't deliver, track or remove
    /// a source package's files, or its `lpm-sources.json` record.
    #[error("source package error: {0}")]
    #[diagnostic(code(lpm::source_package))]
    SourcePackage(String),

    /// An install policy the user or project turned on refused packages, or
    /// couldn't evaluate them and failed closed.
    #[error("install policy error: {0}")]
    #[diagnostic(code(lpm::install_policy))]
    InstallPolicy(String),

    /// An `lpm skills` command, or the skills step of another command,
    /// couldn't read, check, install, link or remove agent skills.
    #[error("skills error: {0}")]
    #[diagnostic(code(lpm::skills))]
    Skills(String),

    /// Swift Package Manager or Xcode couldn't be set up for LPM.dev
    /// packages, or a `swift` or `xcodebuild` run failed.
    #[error("Swift error: {0}")]
    #[diagnostic(code(lpm::swift))]
    Swift(String),

    /// `lpm mcp` couldn't read or change an editor's MCP configuration, or
    /// start its stdio server.
    #[error("MCP error: {0}")]
    #[diagnostic(code(lpm::mcp))]
    Mcp(String),

    /// A publish refused the package or couldn't prepare it: its settings,
    /// contents or limits, the secret scan, the quality gate, or a version
    /// policy.
    #[error("publish error: {0}")]
    #[diagnostic(code(lpm::publish))]
    Publish(String),

    /// The version is already published on the target, so a publish can't
    /// add it again.
    #[error("{0}")]
    #[diagnostic(code(lpm::version_exists))]
    VersionExists(String),

    /// A publish couldn't create or attach the provenance it was asked for:
    /// signing failed, or a provenance bundle is unreadable or doesn't match
    /// the package.
    #[error("provenance signing error: {0}")]
    #[diagnostic(code(lpm::provenance_signing))]
    ProvenanceSigning(String),

    /// No usable CI identity (OIDC) token: the CI provides none, its token
    /// endpoint failed, or the token is malformed or from an issuer LPM
    /// doesn't accept.
    #[error("OIDC error: {0}")]
    #[diagnostic(code(lpm::oidc))]
    Oidc(String),

    /// This machine's own approval (Touch ID, Windows Hello or polkit) isn't
    /// available, or failed.
    #[error("native approval error: {0}")]
    #[diagnostic(code(lpm::native_approval))]
    NativeApproval(String),

    /// A sign-in or approval in the browser timed out, or was denied or
    /// expired.
    #[error("browser authentication failed: {0}")]
    #[diagnostic(code(lpm::browser_auth))]
    BrowserAuth(String),

    /// `lpm tidy` couldn't complete its analysis, so its answer would be
    /// incomplete. Unused or undeclared dependencies are its report, not
    /// errors.
    #[error("tidy error: {0}")]
    #[diagnostic(code(lpm::tidy))]
    Tidy(String),

    #[error(
        "invalid recursive catalog entry for dependency '{dependency}' in catalog '{catalog}': catalog entry value '{specifier}' cannot use the catalog protocol recursively"
    )]
    #[diagnostic(
        code(lpm::catalog_entry_invalid_recursive_definition),
        help("Replace the catalog entry with a concrete version range.")
    )]
    CatalogEntryInvalidRecursiveDefinition {
        dependency: String,
        catalog: String,
        specifier: String,
    },

    /// An `lpm env` command failed. The message says why and, where it
    /// helps, what to do.
    #[error("env error: {0}")]
    #[diagnostic(code(lpm::env))]
    Env(String),

    #[error("environment validation failed:\n{0}")]
    #[diagnostic(
        code(lpm::env_validation),
        help(
            "Resolve the reported error and retry. --no-env-check skips value checks and defaults; declarations and identities must remain valid. Env access checks still apply."
        )
    )]
    EnvValidation(String),

    /// An env project's newer data stopped the operation: a feature this
    /// client doesn't support, or damage. The message says what to do.
    #[error("{0}")]
    #[diagnostic(code(lpm::env_project_refused))]
    EnvProjectRefused(String),

    /// An `lpm` above this one caches what it builds and couldn't be told
    /// which env project this one uses. The message names the marker and
    /// what to do.
    #[error("{0}")]
    #[diagnostic(code(lpm::personal_overrides_unreported))]
    PersonalOverridesUnreported(String),

    /// Local history refused or couldn't do what was asked. `code` is the
    /// stable `history.*` code JSON output gives, and the message says why.
    #[error("{message}")]
    #[diagnostic(code(lpm::history))]
    History { code: &'static str, message: String },

    /// Secret hiding refused the operation. `code` is the stable `env_hidden.*`
    /// code JSON output gives, with optional non-secret `key`, `stage`, and
    /// `target` metadata.
    #[error("{0}")]
    #[diagnostic(code(lpm::env_hidden))]
    EnvHidden(Box<EnvHiddenErrorContext>),

    /// LPM Vault Agent / broker operation failed (`env_broker.*`).
    #[error("{0}")]
    #[diagnostic(code(lpm::env_broker))]
    EnvBroker(Box<EnvBrokerErrorContext>),

    /// Write-time env validation refused to persist invalid values or stale schema state.
    #[error("{0}")]
    #[diagnostic(code(lpm::env_write_validation))]
    EnvWriteValidation(Box<EnvWriteValidationErrorContext>),

    /// Requested environment or explicitly configured `.env` file does not exist.
    #[error("{0}")]
    #[diagnostic(code(lpm::env_not_found))]
    EnvNotFound(Box<EnvNotFoundContext>),

    /// `lpm fmt` refused to format with Oxfmt defaults while a Prettier config is present.
    #[error("{0}")]
    #[diagnostic(code(lpm::fmt_prettier_config_conflict))]
    FmtPrettierConfigConflict(Box<FmtPrettierConfigConflictContext>),

    #[error("environment generation failed:\n{reason}")]
    #[diagnostic(code(lpm::env_generation), help("{help}"))]
    EnvGeneration { reason: String, help: &'static str },

    #[error("{} version {} does not satisfy required {} (from {})", .0.engine, .0.actual, .0.required, .0.from)]
    #[diagnostic(
        code(lpm::engine_mismatch),
        help(
            "Either install a matching version, relax the constraint in package.json > engines, \
             or pass --no-engine-strict / set engine-strict = false in .npmrc or ~/.lpm/config.toml \
             to skip the check."
        )
    )]
    EngineMismatch(Box<EngineMismatchErrorContext>),

    #[error("{} version {} does not satisfy required {} (from {})", .0.engine, .0.actual, .0.required, .0.from)]
    #[diagnostic(
        code(lpm::engine_mismatch),
        help(
            "Either select a matching runtime, relax the constraint in package.json > engines, \
             set package.json > lpm > engineStrict = false, or set engine-strict = false in \
             .npmrc or ~/.lpm/config.toml to skip the check."
        )
    )]
    RunEngineMismatch(Box<EngineMismatchErrorContext>),

    /// Unknown key found while parsing a strict configuration file such as `lpm.json`.
    #[error("{}", format_unknown_config_key(&.0.file, &.0.path, &.0.key, .0.did_you_mean.as_deref()))]
    #[diagnostic(code(lpm::unknown_config_key))]
    UnknownConfigKey(Box<UnknownConfigKeyError>),

    /// Invalid `cacheEnv` pattern (for example, a wildcard) in `lpm.json`.
    #[error("{}", .0.message)]
    #[diagnostic(code(lpm::invalid_cache_env))]
    InvalidCacheEnv(Box<InvalidCacheEnvError>),

    /// `lpm self-update` is in cooldown after a previous failed probe.
    /// Distinct from `Network` because the failure isn't a live network
    /// problem — it's a local cache decision to back off and not
    /// re-hammer the rate-limited / unreachable endpoint.
    #[error("update check paused: {0}")]
    #[diagnostic(
        code(lpm::self_update_paused),
        help("Re-run with --refresh to bypass the cooldown and retry immediately.")
    )]
    SelfUpdatePaused(String),

    /// Update check hit a GitHub API rate limit on the fallback path.
    /// Distinct from `Forbidden` (which reads to users as "you're
    /// banned") because the fix is "wait" or "raise the limit", not
    /// "check your permissions".
    #[error("update check rate-limited: {0}")]
    #[diagnostic(
        code(lpm::self_update_rate_limited),
        help(
            "The GitHub Releases fallback is rate-limited. Wait for the reset, or set \
             GITHUB_TOKEN / GH_TOKEN to raise the limit from 60 to 5000 req/hr."
        )
    )]
    SelfUpdateRateLimited(String),

    #[error("provenance verification failed: {0}")]
    #[diagnostic(
        code(lpm::provenance_verification),
        help(
            "A Sigstore attestation was fetched for this package but failed cryptographic \
             verification (chain, SET, SCT, inclusion proof, DSSE signature, Rekor body, or \
             identity-pin check). The registry may be compromised or serving a corrupt bundle. \
             Use `--unverified-provenance <pkg>` to opt out for this specific package if you \
             have reason to trust it through another channel."
        )
    )]
    ProvenanceVerification(String),

    /// `[sigstore] availability = "strict"` requires verified provenance
    /// for a package, and none could be established: the registry served
    /// no attestation, fetching it failed, or the lockfile records none.
    #[error("provenance unavailable: {0}")]
    #[diagnostic(
        code(lpm::provenance_unavailable),
        help(
            "`[sigstore] availability = \"strict\"` in ~/.lpm/config.toml requires verified \
             provenance for this package. If the registry is unreachable, try again later. A \
             package published without an attestation can't be installed, approved or rebuilt \
             under strict availability; to accept it, set `availability = \"best-effort\"`."
        )
    )]
    ProvenanceUnavailable(String),

    /// `lpm self-update` refused the update: the release didn't verify, or the
    /// installation, its package manager or this machine's state made the
    /// update unsafe. The reason says which. Distinct from `Network`, which
    /// retrying fixes.
    #[error("self-update refused: {0}")]
    #[diagnostic(
        code(lpm::self_update),
        help(
            "Fix what the reason above names, or retry later. If it keeps failing, report it at \
             https://github.com/lpm-dev/rust-client/issues."
        )
    )]
    SelfUpdate(String),

    /// A standalone install's self-update refused the update, with how the
    /// official installer can take over: it verifies the release itself and
    /// installs it in `~/.lpm`, keeping the user's settings.
    #[error("self-update refused: {reason}")]
    #[diagnostic(code(lpm::self_update), help("{recovery}:\n{reinstall_command}"))]
    StandaloneSelfUpdate {
        reason: String,
        recovery: String,
        reinstall_command: String,
    },

    #[error("security floor refused: {0}")]
    #[diagnostic(
        code(lpm::security_floor),
        help(
            "Keep the stricter security posture, or resolve the condition noted above before retrying."
        )
    )]
    SecurityFloor(String),

    #[error("managed security policy denied: {}", .0.message)]
    #[diagnostic(
        code(lpm::managed_policy_denied),
        help(
            "This setting is controlled by a managed security policy and cannot be overridden locally. \
             Contact your administrator to update the managed policy."
        )
    )]
    ManagedPolicyDenied(Box<ManagedPolicyDeniedContext>),

    #[error("release age unverifiable for {}@{} from {}: {} ({})", .0.package, .0.version, .0.registry_url, .0.reason, .0.allowed_opt_out)]
    #[diagnostic(
        code(lpm::release_age_unverifiable),
        help("The registry omitted publish timestamps required to enforce minimumReleaseAge.")
    )]
    ReleaseAgeUnverifiable(Box<ReleaseAgeUnverifiableContext>),

    #[error("security approval store refused: {0}")]
    #[diagnostic(
        code(lpm::security_approval_store),
        help(
            "The local signed security state could not be verified or its key storage backend does not match existing state. \
             If your state was created with the OS keyring, switch back with `lpm config set key-storage keyring` (and unset `LPM_KEY_STORAGE` if set). \
             On headless Linux without a desktop keyring, persist `lpm config set key-storage file`. \
             Only run `lpm security repair` if you intend to quarantine unverified local approvals."
        )
    )]
    SecurityApprovalStore(String),

    #[error("security approval required: {}", .0.message)]
    #[diagnostic(
        code(lpm::security_approval_required),
        help("Approve the requested weakening explicitly, then retry the original command.")
    )]
    SecurityApprovalRequired(Box<SecurityApprovalRequiredErrorContext>),
}

/// What sends the Pool attribution report an install couldn't confirm again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolAttributionRetry {
    /// The project kept what the install changed, so `lpm install` reuses
    /// it and sends only the report, also where an install is frozen, as in
    /// CI once `lpm.lock` exists.
    ProjectInstall,
    /// Nothing the install changed was kept, so the same command installs
    /// again and sends the report.
    SameCommand,
}

impl PoolAttributionRetry {
    /// The retry as the terminal shows it, after `retry`.
    #[inline]
    pub const fn instruction(self) -> &'static str {
        match self {
            Self::ProjectInstall => "run `lpm install` again",
            Self::SameCommand => "run the same command again",
        }
    }

    /// The retry as JSON's `suggested_action`.
    #[inline]
    pub const fn suggested_action(self) -> &'static str {
        match self {
            Self::ProjectInstall => "Run `lpm install` again.",
            Self::SameCommand => "Run the same command again.",
        }
    }
}

impl std::fmt::Display for PoolAttributionRetry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ProjectInstall => {
                "Run `lpm install` again. It reuses what the install kept and sends only the attribution report, which is safe to repeat."
            }
            Self::SameCommand => {
                "Run the same command again. It reuses the cached packages and sends the attribution report, which is safe to repeat."
            }
        })
    }
}

/// The kind of an argument mistake, in the argument parser's own words:
/// [`UsageKind::as_str`] matches the `kind` of the parser's usage errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageKind {
    ArgumentConflict,
    InvalidValue,
    ValueValidation,
    MissingRequiredArgument,
    TooManyValues,
    TooFewValues,
    WrongNumberOfValues,
    UnknownArgument,
    InvalidSubcommand,
    MissingSubcommand,
}

impl UsageKind {
    /// The `kind` a JSON usage error carries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArgumentConflict => "argument_conflict",
            Self::InvalidValue => "invalid_value",
            Self::ValueValidation => "value_validation",
            Self::MissingRequiredArgument => "missing_required_argument",
            Self::TooManyValues => "too_many_values",
            Self::TooFewValues => "too_few_values",
            Self::WrongNumberOfValues => "wrong_number_of_values",
            Self::UnknownArgument => "unknown_argument",
            Self::InvalidSubcommand => "invalid_subcommand",
            Self::MissingSubcommand => "missing_subcommand",
        }
    }
}

fn integrity_subject_suffix(subject: Option<&str>) -> String {
    subject
        .map(|subject| format!(" for {subject}"))
        .unwrap_or_default()
}

/// Thin-pointer wrapper for optional package names inside `LpmError::ScriptPhase`
/// so adding `package` does not grow `LpmError` past downstream `Result` size budgets.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct ScriptPackageName(String);

impl ScriptPackageName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ScriptPackageName {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ScriptPackageName {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

fn script_phase_package_suffix(package: Option<&str>) -> String {
    match package {
        Some(pkg) if !pkg.is_empty() => format!(" ({pkg})"),
        _ => String::new(),
    }
}

/// How to give a one-time password to a command that takes `--otp`.
pub const OTP_REQUIRED_HELP: &str = "Pass a fresh 6-digit authenticator code with `--otp <CODE>`, or run the command in an interactive terminal.";

/// Relay codes that mean the account can't run a tunnel.
pub const TUNNEL_ACCESS_CODES: [&str; 3] =
    ["plan_required", "billing_inactive", "account_not_found"];

/// Rebuilds a message-carrying [`LpmError`] with `note` appended to its
/// message, or hands it back unchanged when its variant isn't listed.
macro_rules! append_note {
    ($error:expr, $note:expr, [$($variant:ident),* $(,)?]) => {
        match $error {
            $(LpmError::$variant(message) => {
                (LpmError::$variant(format!("{message}; {}", $note)), None)
            })*
            LpmError::Io(error) => (
                LpmError::Io(std::io::Error::new(error.kind(), format!("{error}; {}", $note))),
                None,
            ),
            LpmError::Http { status, message } => (
                LpmError::Http {
                    status,
                    message: format!("{message}; {}", $note),
                },
                None,
            ),
            LpmError::PackageInstallDenied { package, version, reason } => (
                LpmError::PackageInstallDenied {
                    package,
                    version,
                    reason: format!("{reason}; {}", $note),
                },
                None,
            ),
            // LPM's words, kept apart from what the registry said.
            LpmError::RegistryHttp(mut answer) => {
                answer.note = Some(match answer.note.take() {
                    Some(earlier) => format!("{earlier}; {}", $note),
                    None => $note.to_string(),
                });
                (LpmError::RegistryHttp(answer), None)
            }
            other => (other, Some($note.to_string())),
        }
    };
}

impl LpmError {
    /// Appends `note`, such as a cleanup that failed after this error or the
    /// step it interrupted, to the error's message, keeping its code: the
    /// error a command reports, and so its JSON `error_code`, stays the one
    /// that happened first. An HTTP failure or registry refusal keeps its
    /// status and the note joins its message. An error whose message can't
    /// carry the note (a child's exit status, a cancelled prompt, a declined
    /// confirmation, another structured or classified error) comes back
    /// unchanged with the note, for the caller to report some other way. A
    /// package the registry wouldn't let this caller install carries it after
    /// the registry's reason.
    #[must_use]
    pub fn with_note(self, note: impl fmt::Display) -> (Self, Option<String>) {
        append_note!(
            self,
            note,
            [
                InvalidPackageName,
                InvalidIntegrity,
                InvalidVersion,
                InvalidVersionRange,
                Registry,
                PublicationUnavailable,
                PeerDependency,
                Network,
                CredentialStorage,
                CredentialStorageLocked,
                Forbidden,
                NotFound,
                Script,
                Cert,
                LpmHome,
                Sandbox,
                Tunnel,
                Proxy,
                Store,
                ProjectFile,
                ProjectLayout,
                Task,
                Plugin,
                Engine,
                Workspace,
                Global,
                Patch,
                Dev,
                Release,
                Migrate,
                Deploy,
                Runtime,
                Audit,
                Exec,
                Lockfile,
                PackageJson,
                Config,
                Hosts,
                Ports,
                Sessions,
                SessionsWaitTimeout,
                Query,
                Ambiguous,
                ReviewRequired,
                Internal,
                Archive,
                DependencySource,
                SourcePackage,
                InstallPolicy,
                Skills,
                Swift,
                Mcp,
                Publish,
                VersionExists,
                ProvenanceSigning,
                Oidc,
                NativeApproval,
                BrowserAuth,
                Tidy,
                CredentialRequired,
                CiReadExchangeFailed,
                SelfUpdatePaused,
                SelfUpdateRateLimited,
                ProvenanceVerification,
                ProvenanceUnavailable,
                SelfUpdate,
                SecurityFloor,
                SecurityApprovalStore,
            ]
        )
    }

    /// Whether the thing asked for doesn't exist: a registry's 404, however
    /// it was described, or a [`LpmError::NotFound`] raised locally, such as
    /// a missing script or file. Test it only on the result of a call whose
    /// local misses may take the same branch as a registry's 404; a
    /// registry fallback taken for a missing local file would be a bug.
    pub fn is_not_found(&self) -> bool {
        match self {
            LpmError::NotFound(_) => true,
            LpmError::RegistryHttp(answer) => answer.status == 404,
            _ => false,
        }
    }

    /// Whether the registry refused the credential's access: a 403.
    pub fn is_forbidden(&self) -> bool {
        match self {
            LpmError::Forbidden(_) => true,
            LpmError::RegistryHttp(answer) => answer.status == 403,
            _ => false,
        }
    }

    /// Whether the credential itself was refused, which no other request
    /// with it will get past.
    pub fn is_credential_failure(&self) -> bool {
        matches!(
            self,
            LpmError::AuthRequired
                | LpmError::CredentialRequired(_)
                | LpmError::CiReadExchangeFailed(_)
                | LpmError::SessionExpired
                | LpmError::EnvTokenRejected
        ) || matches!(self, LpmError::RegistryHttp(answer) if answer.status == 401)
    }

    /// Whether the LPM credential itself was refused: the session, the
    /// environment token, or an lpm.dev 401. Every other lpm.dev request made
    /// with it fails the same way, unlike a 401 from another registry, which
    /// holds its own credential.
    pub fn is_lpm_credential_failure(&self) -> bool {
        match self {
            LpmError::AuthRequired
            | LpmError::CiReadExchangeFailed(_)
            | LpmError::SessionExpired
            | LpmError::EnvTokenRejected => true,
            LpmError::RegistryHttp(answer) => {
                answer.status == 401 && answer.registry_kind == crate::RegistryKind::Lpm
            }
            _ => false,
        }
    }

    /// Whether the registry asked the client to slow down.
    pub fn is_rate_limited(&self) -> bool {
        match self {
            LpmError::RateLimited { .. } => true,
            LpmError::RegistryHttp(answer) => answer.status == 429,
            _ => false,
        }
    }

    /// The HTTP status of a registry's refusal, when the error is one. A
    /// [`LpmError::NotFound`] counts as 404, raised locally or not, with the
    /// same caveat as [`Self::is_not_found`].
    pub fn http_status(&self) -> Option<u16> {
        match self {
            LpmError::Http { status, .. } => Some(*status),
            LpmError::RegistryHttp(answer) => Some(answer.status),
            LpmError::NotFound(_) => Some(404),
            LpmError::Forbidden(_) => Some(403),
            LpmError::RateLimited { .. } => Some(429),
            _ => None,
        }
    }

    /// Names what an [`LpmError::IntegrityMismatch`] checked, unless it
    /// already names it. Any other error comes back unchanged.
    #[must_use]
    pub fn with_integrity_subject(self, subject: impl Into<String>) -> Self {
        match self {
            LpmError::IntegrityMismatch {
                subject: None,
                expected,
                actual,
            } => LpmError::IntegrityMismatch {
                subject: Some(subject.into()),
                expected,
                actual,
            },
            other => other,
        }
    }

    /// The same error naming what it was for, when it's a registry's
    /// refusal that doesn't already.
    #[must_use]
    pub fn with_registry_subject(self, subject: impl Into<String>) -> Self {
        match self {
            LpmError::RegistryHttp(answer) if answer.subject.is_none() => {
                LpmError::RegistryHttp(Box::new(answer.with_subject(subject)))
            }
            other => other,
        }
    }

    /// Whether local secure storage, not the registry, failed: the saved
    /// credential exists but could not be read, so callers must not treat it
    /// as absent or fall back to another source.
    #[inline]
    pub fn is_credential_storage_failure(&self) -> bool {
        matches!(
            self,
            LpmError::CredentialStorage(_) | LpmError::CredentialStorageLocked(_)
        )
    }

    /// The error for a relay refusal with one of [`TUNNEL_ACCESS_CODES`].
    pub fn tunnel_access(code: &str, message: impl Into<String>) -> Self {
        let help = match code {
            "plan_required" => {
                "Tunnels need a Pro plan, or one of your organization's claimed domains. Upgrade at https://lpm.dev/pricing, or name the organization's domain: `lpm tunnel <port> <domain>` or `lpm dev --domain <domain>`."
            }
            // The code comes back for a lapsed Pro account and for an
            // organization alike, and the relay doesn't say which.
            "billing_inactive" => {
                "Billing for the tunnel's account is inactive. For your Pro plan, update your payment method at https://lpm.dev/dashboard/settings/billing; for an organization, an owner can update it in the organization's billing settings on lpm.dev."
            }
            _ => {
                "The tunnel's account is no longer available. Run `lpm login`, then start the tunnel again."
            }
        };
        LpmError::TunnelAccess {
            code: code.to_owned(),
            message: message.into(),
            help: help.to_owned(),
        }
    }

    /// Construct an `env_hidden.reveal_unavailable` refusal.
    pub fn env_hidden_reveal_unavailable(key: Option<String>) -> Self {
        Self::EnvHidden(Box::new(EnvHiddenErrorContext {
            code: ENV_HIDDEN_REVEAL_UNAVAILABLE,
            message: ENV_HIDDEN_REVEAL_UNAVAILABLE_MESSAGE.to_owned(),
            key,
            stage: None,
            target: None,
        }))
    }

    /// Construct an `env_hidden.destination_not_approved` refusal.
    pub fn env_hidden_destination_not_approved(target: Option<String>) -> Self {
        Self::EnvHidden(Box::new(EnvHiddenErrorContext {
            code: ENV_HIDDEN_DESTINATION_NOT_APPROVED,
            message: ENV_HIDDEN_DESTINATION_NOT_APPROVED_MESSAGE.to_owned(),
            key: None,
            stage: None,
            target,
        }))
    }

    /// Construct an `env_hidden.required_key_hidden` refusal.
    pub fn env_hidden_required_key_hidden(
        key: String,
        stage: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::EnvHidden(Box::new(EnvHiddenErrorContext {
            code: ENV_HIDDEN_REQUIRED_KEY_HIDDEN,
            message: message.into(),
            key: Some(key),
            stage,
            target: None,
        }))
    }

    /// Construct an `env_hidden.weaken_refused` refusal.
    pub fn env_hidden_weaken_refused(
        message: impl Into<String>,
        key: Option<String>,
        target: Option<String>,
    ) -> Self {
        Self::EnvHidden(Box::new(EnvHiddenErrorContext {
            code: ENV_HIDDEN_WEAKEN_REFUSED,
            message: message.into(),
            key,
            stage: None,
            target,
        }))
    }

    /// Construct a structured `env_broker.*` error.
    pub fn env_broker(
        code: &'static str,
        message: impl Into<String>,
        key: Option<String>,
        stage: Option<String>,
        target: Option<String>,
        retry_after_secs: Option<u64>,
    ) -> Self {
        Self::EnvBroker(Box::new(EnvBrokerErrorContext {
            code,
            message: message.into(),
            key,
            stage,
            target,
            retry_after_secs,
        }))
    }

    /// Machine-readable error code for structured JSON output.
    ///
    /// Used by the CLI's `--json` flag to provide parseable error responses
    /// for LLMs, MCP servers, and CI/CD pipelines.
    pub fn error_code(&self) -> &'static str {
        match self {
            LpmError::InvalidPackageName(_) => "invalid_package_name",
            LpmError::InvalidIntegrity(_) => "invalid_integrity",
            LpmError::IntegrityMismatch { .. } => "integrity_mismatch",
            LpmError::InvalidVersion(_) => "invalid_version",
            LpmError::InvalidVersionRange(_) => "invalid_version_range",
            LpmError::Registry(_) => "registry",
            LpmError::PackageInstallDenied { .. } => "package_install_denied",
            LpmError::PublicationUnavailable(_) => "publication_unavailable",
            LpmError::PoolAttributionUnconfirmed { .. } => "pool_attribution_unconfirmed",
            LpmError::Resolution(_) => "resolution_failed",
            LpmError::TyposquatSuspected(_) => "typosquat_suspected",
            LpmError::PeerDependency(_) => "peer_dependency",
            LpmError::Network(_) => "network",
            LpmError::Http { .. } => "http",
            LpmError::RegistryHttp(answer) => match answer.status {
                401 => "auth_required",
                403 => "forbidden",
                404 => "not_found",
                429 => "rate_limited",
                _ => "http",
            },
            LpmError::AuthRequired
            | LpmError::CredentialRequired(_)
            | LpmError::CiReadExchangeFailed(_) => "auth_required",
            LpmError::EnvTokenRejected => "env_token_rejected",
            LpmError::CredentialStorage(_) => "credential_storage",
            LpmError::CredentialStorageLocked(_) => "credential_storage_locked",
            LpmError::SudoNotSupported => "sudo_not_supported",
            LpmError::SessionExpired => "session_expired",
            LpmError::UnsupportedAuthSource { .. } => "unsupported_auth_source",
            LpmError::CredentialImportUnavailable { .. } => "credential_import_unavailable",
            LpmError::CredentialImportRejected { .. } => "credential_import_rejected",
            LpmError::OtpRequired { .. } => "otp_required",
            LpmError::BrowserApprovalRequired { .. }
            | LpmError::BrowserApprovalUnavailable { .. } => "browser_approval_required",
            LpmError::OtpInvalid { .. } => "otp_invalid",
            LpmError::ConfirmationRequired { .. } => "confirmation_required",
            LpmError::ConfirmationDeclined(_) => "confirmation_declined",
            LpmError::Usage { .. } => "usage",
            LpmError::Forbidden(_) => "forbidden",
            LpmError::NpmFirewallBlocked(_) => "npm_firewall_blocked",
            LpmError::SocketFirewallBlocked(_) => "socket_firewall_blocked",
            LpmError::NpmFirewallEntitlementRequired { .. } => "npm_firewall_entitlement_required",
            LpmError::UpstreamProxyEntitlementRequired { .. } => {
                "upstream_proxy_entitlement_required"
            }
            LpmError::NotFound(_) => "not_found",
            LpmError::ArtifactUnavailable(context) => match context.kind {
                ArtifactUnavailableKind::Pinned => "pinned_artifact_unavailable",
                ArtifactUnavailableKind::Selected => "selected_artifact_unavailable",
            },
            LpmError::RateLimited { .. } => "rate_limited",
            LpmError::Script(_) => "script",
            LpmError::DependencyBuild(_) => "dependency_build",
            LpmError::ScriptWithOutput { .. } => "script",
            LpmError::ScriptPhase { .. } => "script",
            LpmError::Cert(_) => "cert",
            LpmError::LpmHome(_) => "lpm_home",
            LpmError::Sandbox(_) => "sandbox",
            LpmError::Tunnel(_) => "tunnel",
            LpmError::Proxy(_) => "proxy",
            LpmError::Cron { code, .. } => code,
            LpmError::TunnelAccess { .. } => "tunnel_access",
            LpmError::TunnelDomain { .. } => "tunnel_domain",
            LpmError::Store(_) => "store",
            LpmError::StoreObjectIdentityUnverified(_) => "store_object_identity_unverified",
            LpmError::ProjectFile(_) => "project_file",
            LpmError::ProjectLayout(_) => "project_layout",
            LpmError::ExitCode(_) => "exit_code",
            LpmError::Interrupted { .. } => "interrupted",
            LpmError::StdoutBrokenPipe => "stdout_broken_pipe",
            LpmError::Io(_) => "io",
            LpmError::Json(_) => "json",
            LpmError::Task(_) => "task",
            LpmError::Plugin(_) => "plugin",
            LpmError::Engine(_) => "engine",
            LpmError::Workspace(_) => "workspace",
            LpmError::AffectedBaseNotFound { .. } => "affected_base_not_found",
            LpmError::FocusExcludesTarget(_) => "focus_excludes_target",
            LpmError::InjectedCopyRefresh(_) => "injected_copy_refresh",
            LpmError::Global(_) => "global",
            LpmError::Patch(_) => "patch",
            LpmError::Dev(_) => "dev",
            LpmError::Release(_) => "release",
            LpmError::Migrate(_) => "migrate",
            LpmError::Deploy(_) => "deploy",
            LpmError::Runtime(_) => "runtime",
            LpmError::Audit(_) => "audit",
            LpmError::Exec(_) => "exec",
            LpmError::Lockfile(_) => "lockfile",
            LpmError::PackageJson(_) => "package_json",
            LpmError::Config(_) => "config",
            LpmError::Hosts(_) => "hosts",
            LpmError::Ports(_) => "ports",
            LpmError::Sessions(_) => "sessions",
            LpmError::SessionsWaitTimeout(_) => "sessions_wait_timeout",
            LpmError::Query(_) => "query",
            LpmError::Ambiguous(_) => "ambiguous",
            LpmError::ReviewRequired(_) => "review_required",
            LpmError::Internal(_) => "internal",
            LpmError::Archive(_) => "archive",
            LpmError::DependencySource(_) => "dependency_source",
            LpmError::SourcePackage(_) => "source_package",
            LpmError::InstallPolicy(_) => "install_policy",
            LpmError::Skills(_) => "skills",
            LpmError::Swift(_) => "swift",
            LpmError::Mcp(_) => "mcp",
            LpmError::Publish(_) => "publish",
            LpmError::VersionExists(_) => "version_exists",
            LpmError::ProvenanceSigning(_) => "provenance_signing",
            LpmError::Oidc(_) => "oidc",
            LpmError::NativeApproval(_) => "native_approval",
            LpmError::BrowserAuth(_) => "browser_auth",
            LpmError::Tidy(_) => "tidy",
            LpmError::CatalogEntryInvalidRecursiveDefinition { .. } => {
                "catalog_entry_invalid_recursive_definition"
            }
            LpmError::EnvValidation(_) => "env_validation",
            LpmError::Env(_) => "env",
            LpmError::EnvProjectRefused(_) => "env_project_refused",
            LpmError::PersonalOverridesUnreported(_) => "personal_overrides_unreported",
            LpmError::History { code, .. } => code,
            LpmError::EnvHidden(context) => context.code,
            LpmError::EnvBroker(context) => context.code,
            LpmError::EnvWriteValidation(context) => context.code,
            LpmError::EnvNotFound(_) => "env_not_found",
            LpmError::FmtPrettierConfigConflict(_) => "fmt_prettier_config_conflict",
            LpmError::EnvGeneration { .. } => "env_generation",
            LpmError::EngineMismatch(_) | LpmError::RunEngineMismatch(_) => "engine_mismatch",
            LpmError::SelfUpdatePaused(_) => "self_update_paused",
            LpmError::SelfUpdateRateLimited(_) => "self_update_rate_limited",
            LpmError::ProvenanceVerification(_) => "provenance_verification",
            LpmError::ProvenanceUnavailable(_) => "provenance_unavailable",
            LpmError::SelfUpdate(_) | LpmError::StandaloneSelfUpdate { .. } => "self_update",
            LpmError::SecurityFloor(_) => "security_floor",
            LpmError::ManagedPolicyDenied(_) => "managed_policy_denied",
            LpmError::ReleaseAgeUnverifiable(_) => "release_age_unverifiable",
            LpmError::SecurityApprovalStore(_) => "security_approval_store",
            LpmError::SecurityApprovalRequired(_) => "security_approval_required",
            LpmError::UnknownConfigKey(_) => "unknown_config_key",
            LpmError::InvalidCacheEnv(_) => "invalid_cache_env",
        }
    }
}

fn format_unknown_config_key(
    file: &str,
    path: &str,
    key: &str,
    did_you_mean: Option<&str>,
) -> String {
    match did_you_mean {
        Some(suggestion) => {
            format!("unknown key `{key}` at `{path}` in {file} (did you mean `{suggestion}`?)")
        }
        None => format!("unknown key `{key}` at `{path}` in {file}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miette::Diagnostic;

    #[test]
    fn inactive_billing_points_a_personal_account_and_an_organization_to_their_own_billing() {
        let LpmError::TunnelAccess { help, .. } = LpmError::tunnel_access(
            "billing_inactive",
            "Pro billing is inactive. Update your payment method at https://lpm.dev/dashboard/settings/billing",
        ) else {
            panic!("not a tunnel access error");
        };

        assert!(
            help.contains("https://lpm.dev/dashboard/settings/billing"),
            "{help}"
        );
        assert!(help.contains("organization's billing settings"), "{help}");
    }

    #[test]
    fn task_error_display() {
        let err = LpmError::Task("cache miss".to_string());
        assert_eq!(err.to_string(), "task error: cache miss");
    }

    #[test]
    fn task_error_diagnostic_code() {
        let err = LpmError::Task("cache miss".to_string());
        let code = err.code().unwrap();
        assert_eq!(code.to_string(), "lpm::task");
    }

    #[test]
    fn task_error_help() {
        let err = LpmError::Task("cache miss".to_string());
        let help = err.help().unwrap();
        assert_eq!(
            help.to_string(),
            "Check your task configuration in lpm.json"
        );
    }

    #[test]
    fn plugin_error_display() {
        let err = LpmError::Plugin("version mismatch".to_string());
        assert_eq!(err.to_string(), "plugin error: version mismatch");
    }

    #[test]
    fn plugin_error_diagnostic_code() {
        let err = LpmError::Plugin("version mismatch".to_string());
        let code = err.code().unwrap();
        assert_eq!(code.to_string(), "lpm::plugin");
    }

    #[test]
    fn plugin_error_help() {
        let err = LpmError::Plugin("version mismatch".to_string());
        let help = err.help().unwrap();
        assert_eq!(
            help.to_string(),
            "Run `lpm plugin list` to see installed plugins"
        );
    }

    #[test]
    fn engine_error_display() {
        let err = LpmError::Engine("version mismatch".to_string());
        assert_eq!(err.to_string(), "engine error: version mismatch");
    }

    #[test]
    fn engine_error_diagnostic_code() {
        let err = LpmError::Engine("version mismatch".to_string());
        let code = err.code().unwrap();
        assert_eq!(code.to_string(), "lpm::engine");
    }

    #[test]
    fn engine_error_help() {
        let err = LpmError::Engine("version mismatch".to_string());
        let help = err.help().unwrap();
        assert!(help.to_string().contains("~/.lpm/engines"));
    }

    #[test]
    fn run_engine_mismatch_help_uses_supported_configuration_opt_outs() {
        let err = LpmError::RunEngineMismatch(Box::new(EngineMismatchErrorContext {
            engine: "node".into(),
            required: ">=20".into(),
            actual: "18.0.0".into(),
            from: "package.json > engines.node".into(),
        }));
        let help = err.help().unwrap().to_string();

        assert!(!help.contains("--no-engine-strict"), "help: {help}");
        assert!(help.contains("engineStrict"), "help: {help}");
        assert!(help.contains("engine-strict"), "help: {help}");
    }

    #[test]
    fn a_socket_dev_block_counts_its_packages_and_links_each_to_its_socket_dev_page() {
        let package = SocketFirewallBlockedPackage {
            name: "@acme/tool".into(),
            version: "1.2.3".into(),
            alerts: vec!["malware".into()],
        };
        assert_eq!(package.coordinate(), "@acme/tool@1.2.3");
        assert_eq!(
            package.report_url(),
            "https://socket.dev/npm/package/@acme/tool/overview/1.2.3"
        );
        let one = SocketFirewallBlockedErrorContext {
            packages: vec![package.clone()],
        };
        assert_eq!(one.to_string(), "1 package blocked by Socket.dev Firewall");
        let two = SocketFirewallBlockedErrorContext {
            packages: vec![package.clone(), package],
        };
        assert_eq!(two.to_string(), "2 packages blocked by Socket.dev Firewall");
    }

    #[test]
    fn exit_code_error_display() {
        let err = LpmError::ExitCode(42);
        assert_eq!(err.to_string(), "process exited with code 42");
    }

    #[test]
    fn exit_code_error_diagnostic_code() {
        let err = LpmError::ExitCode(1);
        let code = err.code().unwrap();
        assert_eq!(code.to_string(), "lpm::exit_code");
    }

    #[test]
    fn an_env_error_names_env_and_carries_no_script_guidance() {
        let error = LpmError::Env("no secrets in source environment \"nope\"".into());
        assert_eq!(
            error.to_string(),
            "env error: no secrets in source environment \"nope\""
        );
        assert_eq!(error.code().unwrap().to_string(), "lpm::env");
        assert!(error.help().is_none());
    }

    #[test]
    fn environment_validation_help_describes_value_bypass_and_required_admission() {
        let help = LpmError::EnvValidation("invalid declaration".into())
            .help()
            .unwrap()
            .to_string();
        assert!(help.contains("skips value checks and defaults"), "{help}");
        assert!(
            help.contains("declarations and identities must remain valid"),
            "{help}"
        );
        assert!(help.contains("access checks"), "{help}");
    }

    #[test]
    fn confirmation_required_names_the_change_and_what_to_do_instead() {
        let error = LpmError::ConfirmationRequired {
            command: "lpm ports kill",
            change: "kill 2 processes listening on ports 3000-3001".into(),
            help: "Check them with `lpm ports`, then run it again with `--yes`.",
            agent_command: None,
        };
        assert_eq!(
            error.to_string(),
            "`lpm ports kill` needs `--yes` to kill 2 processes listening on ports 3000-3001 without asking"
        );
        assert_eq!(
            error.help().unwrap().to_string(),
            "Check them with `lpm ports`, then run it again with `--yes`."
        );
    }

    #[test]
    fn script_error_unchanged() {
        let err = LpmError::Script("build failed".to_string());
        assert_eq!(err.to_string(), "script error: build failed");
        let code = err.code().unwrap();
        assert_eq!(code.to_string(), "lpm::script");
        let help = err.help().unwrap();
        assert!(help.to_string().contains("package.json scripts"));
    }

    fn registry_http_error(status: u16) -> crate::RegistryHttpError {
        crate::RegistryHttpError {
            status,
            registry: "https://lpm.dev".into(),
            registry_kind: crate::RegistryKind::Lpm,
            code: Some("VERSION_EXISTS".into()),
            message: "Version 1.0.0 already exists.".into(),
            message_from_registry: true,
            body_kind: crate::RegistryBodyKind::Json,
            request_id: None,
            retry_after_secs: None,
            notice: None,
            subject: None,
            note: None,
        }
    }

    #[test]
    fn only_an_lpm_credential_refusal_stops_every_lpm_lookup() {
        assert!(LpmError::AuthRequired.is_lpm_credential_failure());
        assert!(LpmError::SessionExpired.is_lpm_credential_failure());
        assert!(LpmError::EnvTokenRejected.is_lpm_credential_failure());
        assert!(
            LpmError::RegistryHttp(Box::new(registry_http_error(401))).is_lpm_credential_failure()
        );

        let mut other_registry = registry_http_error(401);
        other_registry.registry = "https://npm.corp.example".into();
        other_registry.registry_kind = crate::RegistryKind::Custom;
        let other_registry = LpmError::RegistryHttp(Box::new(other_registry));
        assert!(other_registry.is_credential_failure());
        assert!(!other_registry.is_lpm_credential_failure());
        assert!(
            !LpmError::RegistryHttp(Box::new(registry_http_error(403))).is_lpm_credential_failure()
        );
    }

    #[test]
    fn registry_refusals_keep_the_codes_their_statuses_always_had() {
        for (status, code) in [
            (401, "auth_required"),
            (403, "forbidden"),
            (404, "not_found"),
            (429, "rate_limited"),
            (409, "http"),
            (503, "http"),
        ] {
            let error = LpmError::RegistryHttp(Box::new(registry_http_error(status)));
            assert_eq!(error.error_code(), code, "{status}");
            assert_eq!(error.http_status(), Some(status));
        }
        let not_found = LpmError::RegistryHttp(Box::new(registry_http_error(404)));
        assert!(not_found.is_not_found());
        assert!(!not_found.is_forbidden());
        assert!(LpmError::NotFound("x".into()).is_not_found());
        assert!(LpmError::RegistryHttp(Box::new(registry_http_error(403))).is_forbidden());
        assert!(LpmError::RegistryHttp(Box::new(registry_http_error(429))).is_rate_limited());
    }

    #[test]
    fn a_registry_refusal_shows_what_the_registry_said_and_what_it_was_for() {
        let error = LpmError::RegistryHttp(Box::new(registry_http_error(409)))
            .with_registry_subject("@lpm.dev/acme.ui@1.0.0");
        assert_eq!(
            error.to_string(),
            "@lpm.dev/acme.ui@1.0.0: lpm.dev answered 409 Conflict: Version 1.0.0 already exists."
        );
    }

    #[test]
    fn error_code_covers_all_variants() {
        // Verify every variant returns a non-empty, unique error code
        let variants: Vec<LpmError> = vec![
            LpmError::InvalidPackageName("x".into()),
            LpmError::InvalidIntegrity("x".into()),
            LpmError::IntegrityMismatch {
                subject: None,
                expected: "a".into(),
                actual: "b".into(),
            },
            LpmError::InvalidVersion("x".into()),
            LpmError::InvalidVersionRange("x".into()),
            LpmError::Registry("x".into()),
            LpmError::PoolAttributionUnconfirmed {
                reason: "x".into(),
                retry: PoolAttributionRetry::SameCommand,
            },
            LpmError::Resolution(Box::new(resolution_error_context())),
            LpmError::PeerDependency("x".into()),
            LpmError::Network("x".into()),
            LpmError::Http {
                status: 500,
                message: "x".into(),
            },
            LpmError::RegistryHttp(Box::new(registry_http_error(409))),
            LpmError::AuthRequired,
            LpmError::CredentialStorage("x".into()),
            LpmError::CredentialStorageLocked("x".into()),
            LpmError::SessionExpired,
            LpmError::UnsupportedAuthSource {
                command: "lpm token-rotate",
                auth_source: "LPM_TOKEN",
            },
            LpmError::CredentialImportUnavailable {
                command: "lpm login --github --save-env-token",
                expected: "GITHUB_TOKEN",
            },
            LpmError::CredentialImportRejected {
                command: "lpm login --gitlab --save-env-token",
                auth_source: "CI_JOB_TOKEN",
            },
            LpmError::OtpRequired {
                command: "lpm token-rotate",
                help: OTP_REQUIRED_HELP,
            },
            LpmError::OtpInvalid {
                command: "lpm token-rotate",
            },
            LpmError::ConfirmationRequired {
                command: "lpm unpublish",
                change: "unpublish @lpm.dev/acme.kit@1.2.3".into(),
                help: "Check the version.",
                agent_command: None,
            },
            LpmError::BrowserApprovalRequired {
                action: "publish".into(),
                auth_url: "https://lpm.dev/cli/approve/x".into(),
                done_url: "https://lpm.dev/api/auth/cli-approvals/x/y".into(),
                accepts_code: false,
                has_passkey: true,
            },
            LpmError::Forbidden("x".into()),
            LpmError::NpmFirewallBlocked(Box::new(NpmFirewallBlockedErrorContext::registry(
                NpmFirewallBlockedPackage {
                    name: "is-number".into(),
                    version: Some("7.0.0".into()),
                    verdict: "malicious".into(),
                    reason: "product_default policy maps malicious to block".into(),
                    decision_id: Some("decision-1".into()),
                    match_source: Some("package".into()),
                    policy_group: None,
                    summary: None,
                    report_url: None,
                    block_class: None,
                    bypassable: false,
                },
            ))),
            LpmError::NpmFirewallEntitlementRequired {
                message: "A Pro account or active org membership is required.".into(),
                reason: Some("personal_plan_not_eligible".into()),
                entitlement_source: None,
            },
            LpmError::UpstreamProxyEntitlementRequired {
                message: "A Pro account or active org membership is required.".into(),
                reason: Some("personal_plan_not_eligible".into()),
                entitlement_source: None,
            },
            LpmError::NotFound("x".into()),
            LpmError::ArtifactUnavailable(Box::new(ArtifactUnavailableErrorContext {
                package: "left-pad".into(),
                version: "1.3.0".into(),
                source: "registry+https://registry.npmjs.org".into(),
                kind: ArtifactUnavailableKind::Pinned,
                lockfiles_preserved: true,
                suggested_command: Some("lpm upgrade left-pad".into()),
            })),
            LpmError::RateLimited {
                retry_after_secs: 5,
            },
            LpmError::Script("x".into()),
            LpmError::DependencyBuild("x".into()),
            LpmError::ScriptWithOutput {
                code: 1,
                stdout: String::new(),
                stderr: String::new(),
            },
            LpmError::ScriptPhase {
                phase: "pretest".into(),
                code: 42,
                package: None,
                stdout: String::new(),
                stderr: String::new(),
            },
            LpmError::Cert("x".into()),
            LpmError::LpmHome("x".into()),
            LpmError::Sandbox("x".into()),
            LpmError::Tunnel("x".into()),
            LpmError::tunnel_access("plan_required", "x"),
            LpmError::Store("x".into()),
            LpmError::StoreObjectIdentityUnverified("x".into()),
            LpmError::ProjectFile("x".into()),
            LpmError::ProjectLayout("x".into()),
            LpmError::ExitCode(1),
            LpmError::Interrupted {
                message: "Install interrupted".into(),
                exit_code: 130,
            },
            LpmError::Io(std::io::Error::other("x")),
            LpmError::Json(serde_json::from_str::<serde_json::Value>("bad").unwrap_err()),
            LpmError::Task("x".into()),
            LpmError::Plugin("x".into()),
            LpmError::Engine("x".into()),
            LpmError::Workspace("x".into()),
            LpmError::AffectedBaseNotFound {
                base_ref: "main".into(),
                detail: "fatal: bad revision 'main'".into(),
            },
            LpmError::FocusExcludesTarget("x".into()),
            LpmError::InjectedCopyRefresh("x".into()),
            LpmError::CatalogEntryInvalidRecursiveDefinition {
                dependency: "react".into(),
                catalog: "default".into(),
                specifier: "catalog:shared".into(),
            },
            LpmError::EnvValidation("x".into()),
            LpmError::History {
                code: "history.entry_not_found",
                message: "x".into(),
            },
            LpmError::env_hidden_reveal_unavailable(Some("API_KEY".into())),
            LpmError::Env("x".into()),
            LpmError::EngineMismatch(Box::new(EngineMismatchErrorContext {
                engine: "lpm".into(),
                required: ">=1.0.0".into(),
                actual: "0.32.0".into(),
                from: "package.json > engines.lpm".into(),
            })),
            LpmError::RunEngineMismatch(Box::new(EngineMismatchErrorContext {
                engine: "node".into(),
                required: ">=20".into(),
                actual: "18.0.0".into(),
                from: "package.json > engines.node".into(),
            })),
            LpmError::SelfUpdatePaused("x".into()),
            LpmError::SelfUpdateRateLimited("x".into()),
            LpmError::StandaloneSelfUpdate {
                reason: "x".into(),
                recovery: "x".into(),
                reinstall_command: "x".into(),
            },
            LpmError::SecurityFloor("x".into()),
            LpmError::ManagedPolicyDenied(Box::new(ManagedPolicyDeniedContext {
                message: "managed policy keeps sandbox.mode at strict".into(),
                policy_path: "/etc/lpm/security-policy.toml".into(),
                control: "sandbox.mode".into(),
                enforced: "strict".into(),
                requested: "default".into(),
                source: None,
                findings: Vec::new(),
                suggested_command: None,
            })),
            LpmError::ReleaseAgeUnverifiable(Box::new(ReleaseAgeUnverifiableContext {
                package: "pkg".into(),
                version: "1.0.0".into(),
                registry_url: "https://registry.npmjs.org".into(),
                registry_host: "registry.npmjs.org".into(),
                reason: "registry omitted publish timestamp".into(),
                allowed_opt_out: "add to minimum-release-age-allow-unverifiable-registries".into(),
                managed: false,
            })),
            LpmError::SecurityApprovalStore("x".into()),
            LpmError::SudoNotSupported,
            LpmError::CredentialRequired("x".into()),
            LpmError::CiReadExchangeFailed("x".into()),
            LpmError::BrowserApprovalUnavailable {
                action: "publish".into(),
                help: "x",
            },
            LpmError::Archive("x".into()),
            LpmError::DependencySource("x".into()),
            LpmError::SourcePackage("x".into()),
            LpmError::InstallPolicy("x".into()),
            LpmError::Skills("x".into()),
            LpmError::Swift("x".into()),
            LpmError::Mcp("x".into()),
            LpmError::Publish("x".into()),
            LpmError::VersionExists("x".into()),
            LpmError::ProvenanceSigning("x".into()),
            LpmError::Oidc("x".into()),
            LpmError::NativeApproval("x".into()),
            LpmError::BrowserAuth("x".into()),
            LpmError::Tidy("x".into()),
            LpmError::EnvNotFound(Box::new(EnvNotFoundContext {
                requested: "stagng".into(),
                available: vec!["staging".into()],
                did_you_mean: Some("staging".into()),
                missing_file: None,
                config_key: None,
                allow_missing_env_hint: true,
                message: "environment 'stagng' not found".into(),
            })),
            LpmError::FmtPrettierConfigConflict(Box::new(FmtPrettierConfigConflictContext {
                prettier_config: ".prettierrc".into(),
                message: "found Prettier configuration '.prettierrc'".into(),
            })),
        ];

        for variant in &variants {
            let code = variant.error_code();
            assert!(
                !code.is_empty(),
                "error_code() returned empty for: {variant}"
            );
        }
    }

    /// Self-update categories must render with their own user-facing
    /// prefixes — not the historical `network error:` (cooldown) or
    /// `forbidden:` (rate limit) which both miscategorised the failure.
    #[test]
    fn self_update_paused_renders_with_correct_prefix() {
        let err = LpmError::SelfUpdatePaused("last attempt failed 10 minutes ago".into());
        let s = err.to_string();
        assert!(
            s.starts_with("update check paused:"),
            "expected dedicated prefix, got: {s}"
        );
        assert!(
            !s.contains("network error"),
            "must not leak into Network category: {s}"
        );
    }

    #[test]
    fn self_update_rate_limited_renders_with_correct_prefix() {
        let err = LpmError::SelfUpdateRateLimited("Try again in 13 minutes".into());
        let s = err.to_string();
        assert!(
            s.starts_with("update check rate-limited:"),
            "expected dedicated prefix, got: {s}"
        );
        assert!(
            !s.contains("forbidden"),
            "must not leak into Forbidden category: {s}"
        );
    }

    /// Help text for the paused variant must surface `--refresh` since
    /// it's the user-controllable knob; help text for the rate-limited
    /// variant must mention GITHUB_TOKEN / GH_TOKEN.
    #[test]
    fn self_update_paused_help_mentions_refresh() {
        let err = LpmError::SelfUpdatePaused("x".into());
        let help = err.help().unwrap().to_string();
        assert!(help.contains("--refresh"), "help: {help}");
    }

    #[test]
    fn self_update_rate_limited_help_mentions_token_env_vars() {
        let err = LpmError::SelfUpdateRateLimited("x".into());
        let help = err.help().unwrap().to_string();
        assert!(help.contains("GITHUB_TOKEN"), "help: {help}");
        assert!(help.contains("GH_TOKEN"), "help: {help}");
    }

    /// A refusal can be about the installation rather than the release, so
    /// its help points at the reason instead of claiming verification failed.
    #[test]
    fn self_update_refusal_help_points_at_the_reason() {
        let help = LpmError::SelfUpdate("x".into()).help().unwrap().to_string();

        assert!(help.contains("the reason above"), "help: {help}");
        assert!(
            !help.contains("could not be cryptographically verified"),
            "help: {help}"
        );
        assert!(
            !help.to_lowercase().contains("install manually"),
            "help: {help}"
        );
    }

    #[test]
    fn refused_standalone_self_update_is_a_self_update_error_naming_the_reinstall_command() {
        let error = LpmError::StandaloneSelfUpdate {
            reason: "the release is not signed".into(),
            recovery: "Reinstall LPM CLI with the official installer".into(),
            reinstall_command: "curl -fsSL https://cli.lpm.dev/install | sh".into(),
        };

        assert_eq!(error.error_code(), "self_update");
        assert_eq!(
            error.to_string(),
            "self-update refused: the release is not signed"
        );
        let help = error.help().unwrap().to_string();
        assert_eq!(
            help,
            "Reinstall LPM CLI with the official installer:\ncurl -fsSL https://cli.lpm.dev/install | sh"
        );
    }

    #[test]
    fn project_layout_help_recommends_replacing_node_modules_without_store_cleanup() {
        let error = LpmError::ProjectLayout("x".into());
        let help = error.help().unwrap().to_string();

        assert!(help.contains("lpm doctor --fix"), "help: {help}");
        assert!(help.contains("real directory"), "help: {help}");
        assert!(!help.contains("store clean"), "help: {help}");
        assert!(!help.contains("cache prune"), "help: {help}");
    }

    #[test]
    fn resolution_fetch_not_found_help_guides_name_check_while_other_fetch_errors_keep_range_help()
    {
        let not_found = LpmError::Resolution(Box::new(ResolutionErrorContext {
            kind: ResolutionFailureKind::FetchFailed,
            package: "lodahs-zz".into(),
            requested: "^1.0.0".into(),
            dependency: "lodahs-zz".into(),
            required_by: None,
            reason: "package not found (HTTP 404)".into(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        }));
        assert_eq!(
            not_found.help().unwrap().to_string(),
            "Check the package name and version."
        );

        let non_404 = LpmError::Resolution(Box::new(ResolutionErrorContext {
            kind: ResolutionFailureKind::FetchFailed,
            package: "pkg-a".into(),
            requested: "workspace:*".into(),
            dependency: "pkg-a".into(),
            required_by: None,
            reason: "published package declares a workspace: range".into(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        }));
        assert!(
            non_404
                .help()
                .unwrap()
                .to_string()
                .contains("Update the requested version range")
        );

        let captive_portal = LpmError::Resolution(Box::new(ResolutionErrorContext {
            kind: ResolutionFailureKind::FetchFailed,
            package: "ms".into(),
            requested: "^2.0.0".into(),
            dependency: "ms".into(),
            required_by: None,
            reason: "received HTML instead of JSON — a proxy, firewall, login page or mirror may have answered".into(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        }));
        let help = captive_portal.help().unwrap().to_string();
        assert!(
            help.contains("network") && help.contains("proxy") && !help.contains("version range"),
            "captive portal fetch error must suggest network/proxy check, got: {help}"
        );
    }

    #[test]
    fn locked_credential_storage_is_a_storage_failure_whose_help_does_not_suggest_signing_in() {
        let locked = LpmError::CredentialStorageLocked("x".into());

        assert!(locked.is_credential_storage_failure());
        assert!(LpmError::CredentialStorage("x".into()).is_credential_storage_failure());
        assert!(!LpmError::AuthRequired.is_credential_storage_failure());
        assert!(!LpmError::Registry("x".into()).is_credential_storage_failure());
        let help = locked.help().unwrap().to_string();
        assert!(
            help.contains("Unlock your graphical login session"),
            "help: {help}"
        );
        assert!(!help.contains("lpm login"), "help: {help}");
    }

    #[test]
    fn store_error_help_distinguishes_permissions_and_disk_full_from_corruption() {
        let perm = LpmError::Store("Permission denied (os error 13)".into())
            .help()
            .unwrap()
            .to_string();
        assert!(perm.contains("permissions"), "perm help: {perm}");
        assert!(!perm.contains("store clean"), "perm help: {perm}");

        let ro = LpmError::Store("Read-only file system (os error 30)".into())
            .help()
            .unwrap()
            .to_string();
        assert!(ro.contains("permissions"), "ro help: {ro}");
        assert!(!ro.contains("store clean"), "ro help: {ro}");

        let enospc = LpmError::Store("No space left on device (os error 28)".into())
            .help()
            .unwrap()
            .to_string();
        assert!(enospc.contains("disk space"), "enospc help: {enospc}");
        assert!(!enospc.contains("store clean"), "enospc help: {enospc}");

        let mac_quota = LpmError::Store("Disc quota exceeded (os error 69)".into())
            .help()
            .unwrap()
            .to_string();
        assert!(
            mac_quota.contains("disk space"),
            "macOS EDQUOT help: {mac_quota}"
        );

        #[cfg(unix)]
        {
            let unix_eio = LpmError::Store("Input/output error (os error 5)".into())
                .help()
                .unwrap()
                .to_string();
            assert!(
                unix_eio.contains("lpm store verify --deep"),
                "Unix EIO must not be misclassified as permissions: {unix_eio}"
            );
        }

        let win_corrupt =
            LpmError::Store("The file or directory is corrupted (os error 1392)".into())
                .help()
                .unwrap()
                .to_string();
        assert!(
            win_corrupt.contains("lpm store verify --deep"),
            "os error 1392 must not match os error 13 prefix: {win_corrupt}"
        );

        let corrupt = LpmError::Store("checksum mismatch for pkg@1.0.0".into())
            .help()
            .unwrap()
            .to_string();
        assert!(
            corrupt.contains("lpm store verify --deep"),
            "corrupt help: {corrupt}"
        );
    }

    #[test]
    fn error_code_specific_values() {
        assert_eq!(LpmError::AuthRequired.error_code(), "auth_required");
        assert_eq!(LpmError::Sandbox("x".into()).error_code(), "sandbox");
        assert_eq!(
            LpmError::CredentialStorage("x".into()).error_code(),
            "credential_storage"
        );
        assert_eq!(
            LpmError::CredentialStorageLocked("x".into()).error_code(),
            "credential_storage_locked"
        );
        assert_eq!(
            LpmError::SudoNotSupported.error_code(),
            "sudo_not_supported"
        );
        assert_eq!(
            LpmError::OtpRequired {
                command: "lpm token-rotate",
                help: OTP_REQUIRED_HELP,
            }
            .error_code(),
            "otp_required"
        );
        assert_eq!(
            LpmError::OtpInvalid {
                command: "lpm token-rotate",
            }
            .error_code(),
            "otp_invalid"
        );
        assert_eq!(
            LpmError::ConfirmationRequired {
                command: "lpm unpublish",
                change: "unpublish @lpm.dev/acme.kit@1.2.3".into(),
                help: "Check the version.",
                agent_command: None,
            }
            .error_code(),
            "confirmation_required"
        );
        assert_eq!(
            LpmError::UnsupportedAuthSource {
                command: "lpm token-rotate",
                auth_source: "LPM_TOKEN",
            }
            .error_code(),
            "unsupported_auth_source"
        );
        assert_eq!(
            LpmError::CredentialImportUnavailable {
                command: "lpm login --github --save-env-token",
                expected: "GITHUB_TOKEN",
            }
            .error_code(),
            "credential_import_unavailable"
        );
        assert_eq!(
            LpmError::CredentialImportRejected {
                command: "lpm login --gitlab --save-env-token",
                auth_source: "CI_JOB_TOKEN",
            }
            .error_code(),
            "credential_import_rejected"
        );
        assert_eq!(LpmError::NotFound("x".into()).error_code(), "not_found");
        assert_eq!(
            LpmError::ArtifactUnavailable(Box::new(ArtifactUnavailableErrorContext {
                package: "left-pad".into(),
                version: "1.3.0".into(),
                source: "registry+https://registry.npmjs.org".into(),
                kind: ArtifactUnavailableKind::Pinned,
                lockfiles_preserved: true,
                suggested_command: Some("lpm upgrade left-pad".into()),
            }))
            .error_code(),
            "pinned_artifact_unavailable"
        );
        assert_eq!(LpmError::Forbidden("x".into()).error_code(), "forbidden");
        assert_eq!(
            LpmError::SocketFirewallBlocked(Box::new(SocketFirewallBlockedErrorContext {
                packages: Vec::new(),
            }))
            .error_code(),
            "socket_firewall_blocked"
        );
        assert_eq!(
            LpmError::NpmFirewallBlocked(Box::new(NpmFirewallBlockedErrorContext::registry(
                NpmFirewallBlockedPackage {
                    name: "is-number".into(),
                    version: Some("7.0.0".into()),
                    verdict: "malicious".into(),
                    reason: "product_default policy maps malicious to block".into(),
                    decision_id: Some("decision-1".into()),
                    match_source: Some("package".into()),
                    policy_group: None,
                    summary: None,
                    report_url: None,
                    block_class: None,
                    bypassable: false,
                }
            )))
            .error_code(),
            "npm_firewall_blocked"
        );
        assert_eq!(
            LpmError::NpmFirewallEntitlementRequired {
                message: "A Pro account or active org membership is required.".into(),
                reason: Some("personal_plan_not_eligible".into()),
                entitlement_source: None,
            }
            .error_code(),
            "npm_firewall_entitlement_required"
        );
        assert_eq!(
            LpmError::UpstreamProxyEntitlementRequired {
                message: "A Pro account or active org membership is required.".into(),
                reason: Some("personal_plan_not_eligible".into()),
                entitlement_source: None,
            }
            .error_code(),
            "upstream_proxy_entitlement_required"
        );
        assert_eq!(LpmError::Network("x".into()).error_code(), "network");
        assert_eq!(
            LpmError::PoolAttributionUnconfirmed {
                reason: "x".into(),
                retry: PoolAttributionRetry::ProjectInstall,
            }
            .error_code(),
            "pool_attribution_unconfirmed"
        );
        assert_eq!(
            LpmError::RateLimited {
                retry_after_secs: 5
            }
            .error_code(),
            "rate_limited"
        );
        assert_eq!(
            LpmError::Http {
                status: 404,
                message: "x".into()
            }
            .error_code(),
            "http"
        );
        assert_eq!(
            LpmError::InvalidPackageName("x".into()).error_code(),
            "invalid_package_name"
        );
        assert_eq!(LpmError::Store("x".into()).error_code(), "store");
        assert_eq!(
            LpmError::StoreObjectIdentityUnverified("x".into()).error_code(),
            "store_object_identity_unverified"
        );
        assert_eq!(
            LpmError::ProjectLayout("x".into()).error_code(),
            "project_layout"
        );
        assert_eq!(
            LpmError::Resolution(Box::new(resolution_error_context())).error_code(),
            "resolution_failed"
        );
        assert_eq!(
            LpmError::PeerDependency("x".into()).error_code(),
            "peer_dependency"
        );
        assert_eq!(LpmError::Task("x".into()).error_code(), "task");
        assert_eq!(LpmError::Plugin("x".into()).error_code(), "plugin");
        assert_eq!(LpmError::Engine("x".into()).error_code(), "engine");
        assert_eq!(LpmError::Workspace("x".into()).error_code(), "workspace");
        assert_eq!(
            LpmError::AffectedBaseNotFound {
                base_ref: "main".into(),
                detail: "fatal: bad revision 'main'".into(),
            }
            .error_code(),
            "affected_base_not_found"
        );
        assert_eq!(
            LpmError::FocusExcludesTarget("x".into()).error_code(),
            "focus_excludes_target"
        );
        assert_eq!(
            LpmError::InjectedCopyRefresh("x".into()).error_code(),
            "injected_copy_refresh"
        );
        assert_eq!(
            LpmError::CatalogEntryInvalidRecursiveDefinition {
                dependency: "react".into(),
                catalog: "default".into(),
                specifier: "catalog:shared".into(),
            }
            .error_code(),
            "catalog_entry_invalid_recursive_definition"
        );
        assert_eq!(
            LpmError::EnvValidation("x".into()).error_code(),
            "env_validation"
        );
        assert_eq!(LpmError::Env("x".into()).error_code(), "env");
        assert_eq!(
            LpmError::History {
                code: "history.entry_not_found",
                message: "no entry in local history has that ID".into(),
            }
            .error_code(),
            "history.entry_not_found"
        );
        assert_eq!(
            LpmError::env_hidden_reveal_unavailable(Some("API_KEY".into())).error_code(),
            ENV_HIDDEN_REVEAL_UNAVAILABLE
        );
        assert_eq!(
            LpmError::env_hidden_destination_not_approved(Some("vercel".into())).error_code(),
            ENV_HIDDEN_DESTINATION_NOT_APPROVED
        );
        assert_eq!(
            LpmError::env_hidden_required_key_hidden(
                "DATABASE_URL".into(),
                Some("development".into()),
                "required key DATABASE_URL is hidden",
            )
            .error_code(),
            ENV_HIDDEN_REQUIRED_KEY_HIDDEN
        );
        assert_eq!(
            LpmError::env_hidden_weaken_refused(
                "cannot weaken protection",
                Some("API_KEY".into()),
                Some("dev".into()),
            )
            .error_code(),
            ENV_HIDDEN_WEAKEN_REFUSED
        );
        assert_eq!(
            LpmError::EngineMismatch(Box::new(EngineMismatchErrorContext {
                engine: "lpm".into(),
                required: ">=1.0.0".into(),
                actual: "0.32.0".into(),
                from: "package.json > engines.lpm".into(),
            }))
            .error_code(),
            "engine_mismatch"
        );
        assert_eq!(
            LpmError::RunEngineMismatch(Box::new(EngineMismatchErrorContext {
                engine: "node".into(),
                required: ">=20".into(),
                actual: "18.0.0".into(),
                from: "package.json > engines.node".into(),
            }))
            .error_code(),
            "engine_mismatch"
        );
        assert_eq!(
            LpmError::SecurityFloor("x".into()).error_code(),
            "security_floor"
        );
        let managed_denied = LpmError::ManagedPolicyDenied(Box::new(ManagedPolicyDeniedContext {
            message: "managed policy keeps sandbox.mode at strict".into(),
            policy_path: "/etc/lpm/security-policy.toml".into(),
            control: "sandbox.mode".into(),
            enforced: "strict".into(),
            requested: "default".into(),
            source: None,
            findings: Vec::new(),
            suggested_command: None,
        }));
        assert_eq!(managed_denied.error_code(), "managed_policy_denied");
        let managed_help = managed_denied.help().unwrap().to_string();
        assert!(!managed_help.contains("force-security-floor"));
        assert!(managed_help.contains("managed security policy"));
        let floor_help = LpmError::SecurityFloor("x".into())
            .help()
            .unwrap()
            .to_string();
        assert!(!floor_help.contains("force-security-floor"));
    }

    fn resolution_error_context() -> ResolutionErrorContext {
        ResolutionErrorContext {
            package: "missing-leaf".into(),
            requested: "^2.0.0".into(),
            dependency: "missing-leaf".into(),
            required_by: Some("parent@1.0.0".into()),
            kind: ResolutionFailureKind::NoMatchingVersion,
            reason: "no published version satisfies ^2.0.0".into(),
            available_versions: Some(1),
            newest_version: Some("1.0.0".into()),
            derivation: None,
        }
    }

    #[test]
    fn a_local_miss_is_not_found_without_a_registry_search_hint() {
        let missing = LpmError::NotFound("no script named 'tset' in package.json".into());

        assert_eq!(missing.error_code(), "not_found");
        assert!(missing.help().is_none());
    }

    #[test]
    fn each_area_failure_has_its_own_code_and_leaves_the_fix_to_its_message() {
        for (error, code) in [
            (LpmError::Global("x".into()), "global"),
            (LpmError::Patch("x".into()), "patch"),
            (LpmError::Dev("x".into()), "dev"),
            (LpmError::Release("x".into()), "release"),
            (LpmError::Migrate("x".into()), "migrate"),
            (LpmError::Deploy("x".into()), "deploy"),
            (LpmError::Runtime("x".into()), "runtime"),
            (LpmError::Audit("x".into()), "audit"),
            (LpmError::Exec("x".into()), "exec"),
            (LpmError::Lockfile("x".into()), "lockfile"),
            (LpmError::PackageJson("x".into()), "package_json"),
            (LpmError::Config("x".into()), "config"),
            (LpmError::Hosts("x".into()), "hosts"),
            (LpmError::Ports("x".into()), "ports"),
            (LpmError::Sessions("x".into()), "sessions"),
            (
                LpmError::SessionsWaitTimeout("timed out".into()),
                "sessions_wait_timeout",
            ),
            (LpmError::Query("x".into()), "query"),
            (LpmError::Ambiguous("x".into()), "ambiguous"),
            (LpmError::ReviewRequired("x".into()), "review_required"),
            (LpmError::Archive("x".into()), "archive"),
            (LpmError::DependencySource("x".into()), "dependency_source"),
            (LpmError::SourcePackage("x".into()), "source_package"),
            (LpmError::InstallPolicy("x".into()), "install_policy"),
            (LpmError::Skills("x".into()), "skills"),
            (LpmError::Swift("x".into()), "swift"),
            (LpmError::Mcp("x".into()), "mcp"),
            (LpmError::Publish("x".into()), "publish"),
            (LpmError::VersionExists("x".into()), "version_exists"),
            (
                LpmError::ProvenanceSigning("x".into()),
                "provenance_signing",
            ),
            (LpmError::Oidc("x".into()), "oidc"),
            (LpmError::NativeApproval("x".into()), "native_approval"),
            (LpmError::BrowserAuth("x".into()), "browser_auth"),
            (LpmError::Tidy("x".into()), "tidy"),
            (LpmError::CredentialRequired("x".into()), "auth_required"),
            (
                LpmError::ConfirmationDeclined("x".into()),
                "confirmation_declined",
            ),
            (
                LpmError::Usage {
                    kind: UsageKind::ArgumentConflict,
                    message: "x".into(),
                },
                "usage",
            ),
        ] {
            assert_eq!(error.error_code(), code);
            assert!(error.help().is_none(), "{code} must not carry a fixed hint");
        }
    }

    #[test]
    fn an_internal_error_asks_for_a_bug_report() {
        let error = LpmError::Internal("dev state lock is poisoned".into());

        assert_eq!(error.error_code(), "internal");
        assert!(
            error
                .help()
                .unwrap()
                .to_string()
                .contains("https://github.com/lpm-dev/rust-client/issues")
        );
    }

    #[test]
    fn a_script_error_hint_no_longer_points_at_listing_scripts() {
        let help = LpmError::Script("failed to execute 'vite'".into())
            .help()
            .unwrap()
            .to_string();

        assert!(help.contains("package.json scripts"));
        assert!(!help.contains("lpm run"));
    }

    #[test]
    fn a_note_joins_the_message_and_the_first_errors_code_stays() {
        let (error, unreported) = LpmError::Dev("endpoint publish failed".into())
            .with_note("restoring routes also failed");
        assert_eq!(error.error_code(), "dev");
        assert_eq!(
            error.to_string(),
            "lpm dev error: endpoint publish failed; restoring routes also failed"
        );
        assert!(unreported.is_none());

        let (io, unreported) = LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "disk full",
        ))
        .with_note("the journal was preserved");
        let LpmError::Io(inner) = &io else {
            panic!("an I/O error stays an I/O error: {io:?}");
        };
        assert_eq!(inner.kind(), std::io::ErrorKind::StorageFull);
        assert!(
            io.to_string()
                .ends_with("disk full; the journal was preserved")
        );
        assert!(unreported.is_none());
    }

    #[test]
    fn an_integrity_mismatch_names_the_package_a_caller_adds_once() {
        let unnamed = LpmError::IntegrityMismatch {
            subject: None,
            expected: "sha512-a".into(),
            actual: "sha512-b".into(),
        };
        assert_eq!(
            unnamed.to_string(),
            "integrity mismatch: expected sha512-a, got sha512-b"
        );

        let named = unnamed
            .with_integrity_subject("lodash@4.17.21")
            .with_integrity_subject("outer@1.0.0");
        assert_eq!(named.error_code(), "integrity_mismatch");
        assert_eq!(
            named.to_string(),
            "integrity mismatch for lodash@4.17.21: expected sha512-a, got sha512-b"
        );
        assert_eq!(
            LpmError::Store("x".into())
                .with_integrity_subject("lodash@4.17.21")
                .to_string(),
            "store error: x"
        );
    }

    #[test]
    fn a_missing_credential_for_another_target_is_auth_required_without_lpm_login_advice() {
        let error = LpmError::CredentialRequired(
            "GitHub Packages needs a token; set GITHUB_TOKEN or NODE_AUTH_TOKEN".into(),
        );

        assert_eq!(error.error_code(), "auth_required");
        assert!(error.help().is_none());
        assert!(error.is_credential_failure());
        assert!(!error.is_lpm_credential_failure());
        assert_eq!(
            error.to_string(),
            "authentication required: GitHub Packages needs a token; set GITHUB_TOKEN or NODE_AUTH_TOKEN"
        );
    }

    #[test]
    fn a_failed_ci_read_exchange_is_auth_required_naming_its_reason_and_the_fix() {
        let error = LpmError::CiReadExchangeFailed(
            "OIDC_READ_POLICY_DISABLED: the read policy is turned off".into(),
        );

        assert_eq!(error.error_code(), "auth_required");
        assert!(error.is_credential_failure());
        assert!(error.is_lpm_credential_failure());
        assert_eq!(
            error.to_string(),
            "authentication required: this CI job's OIDC token couldn't be exchanged for a read token: OIDC_READ_POLICY_DISABLED: the read policy is turned off"
        );
        let help = error.help().unwrap().to_string();
        assert!(help.contains("Fix what the reason names"), "{help}");
        assert!(help.contains("LPM_TOKEN"), "{help}");
        assert!(!help.contains("lpm login"), "{help}");
    }

    #[test]
    fn a_one_time_password_request_carries_the_help_its_command_gives() {
        let lpm = LpmError::OtpRequired {
            command: "lpm publish",
            help: OTP_REQUIRED_HELP,
        };
        let npm = LpmError::OtpRequired {
            command: "lpm verify-npm",
            help: "Run the command again in an interactive terminal to enter the code.",
        };

        assert_eq!(lpm.error_code(), "otp_required");
        assert!(lpm.help().unwrap().to_string().contains("--otp <CODE>"));
        assert_eq!(npm.error_code(), "otp_required");
        assert!(!npm.help().unwrap().to_string().contains("--otp"));
    }

    #[test]
    fn a_browser_approval_this_run_cannot_wait_for_shares_the_approval_code() {
        let error = LpmError::BrowserApprovalUnavailable {
            action: "stage publish".into(),
            help: "Run the command again in a terminal without `--yes`.",
        };

        assert_eq!(error.error_code(), "browser_approval_required");
        assert_eq!(
            error.to_string(),
            "stage publish needs your approval in the browser"
        );
        assert_eq!(
            error.help().unwrap().to_string(),
            "Run the command again in a terminal without `--yes`."
        );
    }

    #[test]
    fn an_already_published_version_reads_as_its_own_message() {
        let error = LpmError::VersionExists("version 1.0.0 already exists on npm for pkg".into());

        assert_eq!(error.error_code(), "version_exists");
        assert_eq!(
            error.to_string(),
            "version 1.0.0 already exists on npm for pkg"
        );
    }

    #[test]
    fn a_note_joins_every_new_area_code_without_changing_it() {
        for error in [
            LpmError::Archive("x".into()),
            LpmError::DependencySource("x".into()),
            LpmError::SourcePackage("x".into()),
            LpmError::InstallPolicy("x".into()),
            LpmError::Skills("x".into()),
            LpmError::Swift("x".into()),
            LpmError::Mcp("x".into()),
            LpmError::Publish("x".into()),
            LpmError::VersionExists("x".into()),
            LpmError::ProvenanceSigning("x".into()),
            LpmError::Oidc("x".into()),
            LpmError::NativeApproval("x".into()),
            LpmError::BrowserAuth("x".into()),
            LpmError::Tidy("x".into()),
            LpmError::CredentialRequired("x".into()),
            LpmError::CiReadExchangeFailed("x".into()),
        ] {
            let code = error.error_code();
            let (error, unreported) = error.with_note("cleanup also failed");
            assert_eq!(error.error_code(), code);
            assert!(error.to_string().ends_with("x; cleanup also failed"));
            assert!(unreported.is_none(), "{code} must carry its note");
        }
    }

    #[test]
    fn a_note_joins_an_http_failure_and_keeps_its_status() {
        let (error, unreported) = LpmError::Http {
            status: 503,
            message: "replacement failed (503 Service Unavailable)".into(),
        }
        .with_note("rerun `lpm setup local`");

        assert!(unreported.is_none());
        assert_eq!(error.error_code(), "http");
        assert_eq!(error.http_status(), Some(503));
        assert!(
            error
                .to_string()
                .ends_with("replacement failed (503 Service Unavailable); rerun `lpm setup local`"),
            "{error}"
        );
    }

    #[test]
    fn a_note_joins_a_registry_refusal_and_keeps_what_the_registry_said() {
        let mut answer = registry_http_error(503);
        answer.retry_after_secs = Some(7);
        let (error, unreported) =
            LpmError::RegistryHttp(Box::new(answer)).with_note("rerun `lpm setup local`");

        assert!(unreported.is_none());
        assert_eq!(error.http_status(), Some(503));
        let LpmError::RegistryHttp(answer) = &error else {
            panic!("a registry refusal stays one: {error:?}");
        };
        assert_eq!(answer.code.as_deref(), Some("VERSION_EXISTS"));
        assert_eq!(answer.retry_after_secs, Some(7));
        assert_eq!(answer.message, "Version 1.0.0 already exists.");
        assert!(answer.message_from_registry);
        assert_eq!(answer.note.as_deref(), Some("rerun `lpm setup local`"));
        assert_eq!(
            error.to_string(),
            "lpm.dev answered 503 Service Unavailable: Version 1.0.0 already exists (retry after 7s); rerun `lpm setup local`"
        );
    }

    #[test]
    fn a_second_note_on_a_registry_refusal_follows_the_first() {
        let (error, _) = LpmError::RegistryHttp(Box::new(registry_http_error(409)))
            .with_note("the pending token stays in .npmrc");
        let (error, unreported) = error.with_note("rolling back .npmrc also failed");

        assert!(unreported.is_none());
        let LpmError::RegistryHttp(answer) = &error else {
            panic!("a registry refusal stays one: {error:?}");
        };
        assert_eq!(answer.message, "Version 1.0.0 already exists.");
        assert_eq!(
            answer.note.as_deref(),
            Some("the pending token stays in .npmrc; rolling back .npmrc also failed")
        );
    }

    #[test]
    fn a_note_naming_the_package_keeps_the_refusal_named_for_it() {
        let answer = registry_http_error(409).with_subject("@lpm.dev/acme.ui@1.0.0");
        let (error, _) = LpmError::RegistryHttp(Box::new(answer))
            .with_note("@lpm.dev/acme.ui@1.0.0 was not published");

        assert_eq!(
            error.to_string(),
            "@lpm.dev/acme.ui@1.0.0: lpm.dev answered 409 Conflict: Version 1.0.0 already exists; @lpm.dev/acme.ui@1.0.0 was not published"
        );
    }

    #[test]
    fn a_note_follows_the_registry_reason_a_package_install_was_denied() {
        let (error, unreported) = LpmError::PackageInstallDenied {
            package: "@lpm.dev/acme.ui".into(),
            version: "1.0.0".into(),
            reason: "Package access denied".into(),
        }
        .with_note("the read exchange failed");

        assert!(unreported.is_none());
        assert_eq!(error.error_code(), "package_install_denied");
        assert_eq!(
            error.to_string(),
            "cannot install @lpm.dev/acme.ui@1.0.0: Package access denied; the read exchange failed"
        );
    }

    #[test]
    fn a_status_or_a_declined_prompt_hands_its_note_back_unchanged() {
        for error in [
            LpmError::ExitCode(130),
            LpmError::ConfirmationDeclined("Unpublish cancelled".into()),
        ] {
            let code = error.error_code();
            let (error, unreported) = error.with_note("stopping the tunnel also failed");
            assert_eq!(error.error_code(), code);
            assert_eq!(
                unreported.as_deref(),
                Some("stopping the tunnel also failed")
            );
        }
    }

    #[test]
    fn dependency_build_failure_help_does_not_blame_project_scripts() {
        use miette::Diagnostic as _;

        let err = LpmError::DependencyBuild("1 package(s) failed to build".into());
        assert_eq!(err.error_code(), "dependency_build");
        let help = err.help().unwrap().to_string();
        assert!(
            !help.contains("package.json scripts or lpm.json tasks"),
            "dependency build error should not point users at project scripts: {help}"
        );
    }

    #[test]
    fn fetch_failed_help_does_not_misclassify_package_names_as_proxy_or_html_errors() {
        let pkg_name_err = ResolutionErrorContext {
            package: "http-proxy".into(),
            requested: "^1.0.0".into(),
            dependency: "http-proxy".into(),
            required_by: None,
            kind: ResolutionFailureKind::FetchFailed,
            reason: "failed to resolve http-proxy and html-entities (connect-redis)".into(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        };
        let help = resolution_error_help(&pkg_name_err);
        assert!(
            !help.contains("captive portal"),
            "package names containing proxy/html/connect must not trigger proxy/HTML help: {help}"
        );

        let html_err = ResolutionErrorContext {
            package: "lodash".into(),
            requested: "^4.0.0".into(),
            dependency: "lodash".into(),
            required_by: None,
            kind: ResolutionFailureKind::FetchFailed,
            reason: "registry returned an HTML page instead of JSON".into(),
            available_versions: None,
            newest_version: None,
            derivation: None,
        };
        assert!(resolution_error_help(&html_err).contains("captive portal"));
    }
}
