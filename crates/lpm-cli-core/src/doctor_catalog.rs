//! Canonical catalog of every check `lpm doctor` can emit.
//!
//! Pairs with the `Check` struct in [`crate::commands::doctor`]: the
//! emitted row carries the runtime severity + dynamic detail, while
//! a [`CheckEntry`] in this module carries the static metadata —
//! description, when-fires, remediation, possible severities,
//! optional auto-fix command.
//!
//! ## Drift posture
//!
//! Two layers of guarantee, with different strengths:
//!
//! 1. **Call site → catalog reference (by construction).**
//!    The `Check::pass / fail / warn` constructors take
//!    `&'static CheckEntry`, not `&str`. Code that runs at runtime
//!    must point at a registered static — there is no path to emit
//!    a `Check` whose code is not a static defined in this module.
//!
//! 2. **Catalog static → inventory list (test-guarded).**
//!    The [`CLI_CATALOG`] and [`MANIFEST_COMPAT_ENTRIES`] slices
//!    that drive `lpm doctor list` are **hand-maintained**. A new
//!    `pub static FOO: CheckEntry` can compile and run perfectly
//!    without being registered into either slice — in which case
//!    the inventory would silently miss it. The drift-guard test
//!    `every_pub_static_check_entry_is_registered_for_listing`
//!    closes that gap by parsing this file's source and asserting
//!    every `pub static <NAME>: CheckEntry` declaration appears as
//!    `&NAME,` in one of the registration slices.
//!
//! Together these mean: the runtime cannot emit an unregistered
//! code, and a catalog static cannot be declared without showing up
//! in `lpm doctor list`. Drift is caught at unit-test time before it
//! can land.
//!
//! `lpm doctor list [--json]` reads this catalog plus the workspace-
//! owned [`lpm_workspace::MANIFEST_COMPAT_CATALOG`] and emits the
//! unified inventory.
//!
//! ## Adding a new check
//!
//! 1. Add a new `pub static FOO: CheckEntry = CheckEntry { ... }` in
//!    this module, in the matching category section.
//! 2. Add `&FOO,` to [`CLI_CATALOG`] (or [`MANIFEST_COMPAT_ENTRIES`])
//!    so the listing surface picks it up. The drift-guard test
//!    `every_pub_static_check_entry_is_registered_for_listing` will
//!    fail loudly if you forget.
//! 3. Use it at the emission site as `Check::pass(&FOO, detail)` /
//!    `Check::fail` / `Check::warn`. The constructor `debug_assert!`s
//!    that the chosen severity is in `entry.possible_severities`.
//! 4. Add an integration test (e.g.
//!    `tests/workflows/tests/check_typescript.rs`) that pins the
//!    new code's emission contract end-to-end.

use std::fmt;

/// Severity of a single check row. Mirrors the runtime `Severity`
/// enum in [`crate::commands::doctor`] but lives here because the
/// catalog is the canonical declaration of which severities a code
/// can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Pass,
    Fail,
    Warn,
}

impl Severity {
    /// Stable string form for `--json` output. Match against this in
    /// downstream tooling — never against the human-readable name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Severity::Pass => "pass",
            Severity::Fail => "fail",
            Severity::Warn => "warn",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime action executed by `lpm doctor --fix` for a catalog entry.
///
/// The catalog stores this enum instead of a display string so runtime
/// dispatch must handle every action exhaustively. [`Self::label`] keeps
/// the existing `auto_fix` JSON field stable for automation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DoctorFix {
    ReplaceNodeModulesLink,
    PruneStore,
    InstallProject,
    RemoveObsoleteBinaryLockfile,
    InstallNodeSpec,
    InstallNode22,
    InstallBunSpec,
    FormatProject,
    ClaimTunnel,
    UpdatePlugin,
}

impl DoctorFix {
    /// Stable string emitted as `auto_fix` by `lpm doctor list --json`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReplaceNodeModulesLink => "lpm doctor --fix",
            Self::PruneStore => "lpm cache prune --apply",
            Self::InstallProject => "lpm install",
            Self::RemoveObsoleteBinaryLockfile => "remove lpm.lockb",
            Self::InstallNodeSpec => "lpm use node@<spec>",
            Self::InstallNode22 => "lpm use node@22",
            Self::InstallBunSpec => "lpm use bun@<spec>",
            Self::FormatProject => "lpm fmt",
            Self::ClaimTunnel => "lpm tunnel claim <domain>",
            Self::UpdatePlugin => "lpm plugin update <name>",
        }
    }

    /// Whether an emitted check must carry a structured runtime target.
    pub const fn requires_target(self) -> bool {
        matches!(
            self,
            Self::InstallNodeSpec
                | Self::InstallNode22
                | Self::InstallBunSpec
                | Self::ClaimTunnel
                | Self::UpdatePlugin
        )
    }
}

/// Doctor execution tier. Drives the `lpm doctor` vs `lpm doctor --all`
/// split: fast-mode runs only `Tier::Fast` rows (zero network, zero
/// subprocess except `node --version` for runtime detection), while
/// `--all` runs the full catalog. Orthogonal to [`Category`] — any
/// category can contain rows of either tier (e.g. `Infrastructure`
/// holds `GLOBAL_STORE_*` in `Fast` and `REGISTRY_*` in `Extended`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Core-health rows that explain "why is this project broken
    /// right now?" — local-only, no network, no subprocess spawn
    /// except `node --version` (2s-bounded) for runtime detection.
    Fast,
    /// Everything else: registry / auth probes, tunnel diagnostics,
    /// lint / fmt subprocesses, TypeScript / plugin reachability,
    /// global-install hygiene, sandbox probe, manifest-compat sweep,
    /// project-maintenance rows (tracked `.lpm/` state, virtual-store
    /// orphan counts).
    Extended,
}

impl Tier {
    /// Stable string form for `--json` output and the `tier` field on
    /// `lpm doctor list --json`. Match against this in downstream
    /// tooling.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Tier::Fast => "fast",
            Tier::Extended => "extended",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level grouping of checks. Drives section headings in the
/// human-mode `lpm doctor list` output and the `category` field in
/// `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Infrastructure,
    Auth,
    Policy,
    ProjectState,
    LpmJson,
    Runtime,
    Tunnel,
    CodeQuality,
    TypeScript,
    Plugin,
    Workspace,
    Globals,
    Sandbox,
    Provenance,
    ManifestCompat,
}

impl Category {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Category::Infrastructure => "Infrastructure",
            Category::Auth => "Auth",
            Category::Policy => "Policy extensions",
            Category::ProjectState => "Project state",
            Category::LpmJson => "lpm.json",
            Category::Runtime => "Runtime",
            Category::Tunnel => "Tunnel",
            Category::CodeQuality => "Code quality",
            Category::TypeScript => "TypeScript",
            Category::Plugin => "Plugin",
            Category::Workspace => "Workspace",
            Category::Globals => "Global installs",
            Category::Sandbox => "Sandbox + scripts",
            Category::Provenance => "Sigstore provenance",
            Category::ManifestCompat => "Manifest compat",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One canonical entry in the doctor catalog.
#[derive(Debug, Clone, Copy)]
pub struct CheckEntry {
    /// Stable snake_case identifier emitted as `code` in
    /// `lpm doctor --json`. Match on this in automation. Never
    /// changes once shipped.
    pub code: &'static str,
    /// Short human-readable label. Goes into `check` in the doctor
    /// JSON. Wording can change.
    pub name: &'static str,
    /// Top-level grouping for inventory display.
    pub category: Category,
    /// Execution tier — drives `lpm doctor` (fast) vs `lpm doctor
    /// --all` (full). Orthogonal to [`Category`]: any category can
    /// hold rows of either tier.
    pub tier: Tier,
    /// Short description of what this code expresses. Typically one
    /// sentence; up to two for codes whose context needs a clarifier.
    pub description: &'static str,
    /// Conditions under which the row actually fires at runtime.
    pub when_fires: &'static str,
    /// Suggested remediation. CLI command, doc pointer, or a
    /// short instruction. The `detail` on the emitted row may
    /// echo this verbatim or expand on it.
    pub remediation: &'static str,
    /// Severities this code can take. Most entries have exactly
    /// one; the field is plural to express codes that may pass or
    /// warn depending on transient state.
    pub possible_severities: &'static [Severity],
    /// `lpm doctor --fix` action, if there is one. None means the
    /// remediation is the user's call — e.g. logging in.
    pub auto_fix: Option<DoctorFix>,
}

impl CheckEntry {
    /// True when `severity` is one of the entry's declared
    /// `possible_severities`. Drives the `debug_assert!` inside the
    /// `Check` constructors.
    pub fn permits(&self, severity: Severity) -> bool {
        self.possible_severities.contains(&severity)
    }
}

// ──────────────────────────────────────────────────────────────────
// Infrastructure
// ──────────────────────────────────────────────────────────────────

pub static REGISTRY_REACHABLE: CheckEntry = CheckEntry {
    code: "registry_reachable",
    name: "Registry",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The configured registry responds to its health endpoint.",
    when_fires: "Registry health check returned 2xx within the timeout.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static REGISTRY_UNREACHABLE: CheckEntry = CheckEntry {
    code: "registry_unreachable",
    name: "Registry",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The configured registry could not be reached.",
    when_fires: "Registry health endpoint timed out, returned non-2xx, or DNS failed.",
    remediation: "Check network connectivity, firewall rules, or the registry status page.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static GLOBAL_STORE_ACCESSIBLE: CheckEntry = CheckEntry {
    code: "global_store_accessible",
    name: "Global store",
    category: Category::Infrastructure,
    tier: Tier::Fast,
    description: "The shared content-addressable store at `~/.lpm/store/` resolves.",
    when_fires: "Default store location is readable.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_STORE_INACCESSIBLE: CheckEntry = CheckEntry {
    code: "global_store_inaccessible",
    name: "Global store",
    category: Category::Infrastructure,
    tier: Tier::Fast,
    description: "The shared content-addressable store could not be located or read.",
    when_fires: "`PackageStore::default_location()` errored out (HOME unset, permissions, missing dir).",
    remediation: "Verify `$HOME` is set and that `~/.lpm/store/` is writable. Re-run `lpm install` to recreate.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Auth
// ──────────────────────────────────────────────────────────────────

pub static AUTH_VALID: CheckEntry = CheckEntry {
    code: "auth_valid",
    name: "Authentication",
    category: Category::Auth,
    tier: Tier::Extended,
    description: "A registry auth token is present and `whoami` succeeds.",
    when_fires: "Stored token authenticated against the registry within the timeout.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static AUTH_INVALID: CheckEntry = CheckEntry {
    code: "auth_invalid",
    name: "Authentication",
    category: Category::Auth,
    tier: Tier::Extended,
    description: "The registry rejected the selected credential.",
    when_fires: "`whoami` returned 401 / 403 against the selected credential.",
    remediation: "Replace or unset `LPM_TOKEN` if it supplies the token. For a rejected saved login, run `lpm login`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static AUTH_MISSING: CheckEntry = CheckEntry {
    code: "auth_missing",
    name: "Authentication",
    category: Category::Auth,
    tier: Tier::Extended,
    description: "No registry auth token is configured.",
    when_fires: "No token in keychain / file backend for the configured registry origin.",
    remediation: "Run `lpm login`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static AUTH_UNVERIFIED: CheckEntry = CheckEntry {
    code: "auth_unverified",
    name: "Authentication",
    category: Category::Auth,
    tier: Tier::Extended,
    description: "A registry auth token is present, but the registry did not return an authentication decision.",
    when_fires: "The authenticated whoami probe times out or fails for a reason other than HTTP 401 / 403.",
    remediation: "Check registry availability and retry. Re-authenticate only when the registry explicitly rejects the token.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static AUTH_STORAGE_KEYCHAIN: CheckEntry = CheckEntry {
    code: "auth_storage_keychain",
    name: "Auth storage backend",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "Stored auth material for the configured registry is protected by the OS keychain.",
    when_fires: "A locally stored auth token or refresh token exists for the configured registry and is keychain-backed.",
    remediation: "No action — keychain-backed storage is the recommended backend.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static AUTH_STORAGE_FALLBACK: CheckEntry = CheckEntry {
    code: "auth_storage_fallback",
    name: "Auth storage backend",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "Stored auth material for the configured registry is using encrypted file fallback instead of the OS keychain.",
    when_fires: "A locally stored auth token or refresh token exists for the configured registry and at least one stored credential is file-backed.",
    remediation: "Unlock or repair the OS keychain and run `lpm login` again so LPM CLI can store auth material in keychain-backed storage.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static VAULT_STORAGE_KEYCHAIN: CheckEntry = CheckEntry {
    code: "vault_storage_keychain",
    name: "Local secret storage",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "macOS Keychain is the selected backend for local secrets. This result \
         does not probe Keychain access or secret decryption.",
    when_fires: "Running on macOS with the default local-secret backend selected.",
    remediation: "No action — informational backend selection. A secret operation reports access or decryption errors.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static VAULT_STORAGE_NATIVE: CheckEntry = CheckEntry {
    code: "vault_storage_native",
    name: "Local secret storage",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "A native data key is available, or the OS secure store is the preferred \
         backend for new local secrets. Read the diagnostic detail to distinguish these states. \
         This result does not prove that LPM CLI can decrypt every secret.",
    when_fires: "Running on Linux or Windows with no active encrypted-file fallback key, or with \
         a native local data key already present.",
    remediation: "No action — read the detail to distinguish an available native key from a preferred backend.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static VAULT_STORAGE_NATIVE_WITH_FALLBACK: CheckEntry = CheckEntry {
    code: "vault_storage_native_with_fallback",
    name: "Local secret storage",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "The local data key is available from the OS secure store, but the older \
         on-disk fallback key is still present and can decrypt the same local encrypted secrets.",
    when_fires: "Running on Linux or Windows after native-key promotion could not remove the \
         encrypted-file fallback key.",
    remediation: "Check ownership and permissions for the LPM home (~/.lpm, or $LPM_HOME), then run \
         an `lpm env` command again so LPM CLI can remove its .vault-fallback-key after verifying the \
         native key.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static VAULT_STORAGE_FALLBACK: CheckEntry = CheckEntry {
    code: "vault_storage_fallback",
    name: "Local secret storage",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "Local secrets are encrypted with an on-disk key file (.vault-fallback-key in the \
         LPM home, 0600) using a random 256-bit key and AES-256-GCM. The fallback path is correct cryptographically, \
         but any process running as your user can read the key file and decrypt the local secrets — \
         there is no per-app ACL the way macOS Keychain provides. This is a documented \
         platform limitation, not a bug.",
    when_fires: "Running on Linux or Windows with an active encrypted-file fallback key because \
         native secure storage was unavailable before the data key was promoted.",
    remediation: "Treat the host as the trust boundary: assume any same-UID code-execution \
         primitive on this machine can read local secrets. Do not run untrusted lifecycle \
         scripts in unsandboxed mode. Keep lifecycle scripts sandboxed and unlock or repair the \
         OS secure store so LPM CLI can promote the data key.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static LPM_HOME_DEFAULT_STATE_UNUSED: CheckEntry = CheckEntry {
    code: "lpm_home_default_state_unused",
    name: "LPM home",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "`LPM_HOME` points LPM CLI at another home, which keeps its own login and local \
         env secrets. The login or local env data in `~/.lpm` is not used while it is set.",
    when_fires: "`LPM_HOME` names a directory other than `~/.lpm`, and `~/.lpm` holds login or \
         local env files.",
    remediation: "Run `lpm login`, and `lpm env pull` in each project, with this `LPM_HOME`, or \
         unset `LPM_HOME` to use `~/.lpm` again.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static VAULT_STORAGE_UNAVAILABLE: CheckEntry = CheckEntry {
    code: "vault_storage_unavailable",
    name: "Local secret storage",
    category: Category::Auth,
    tier: Tier::Fast,
    description: "Encrypted local secret files exist locally, but LPM CLI cannot access either the OS-protected \
         local data key or the encrypted-file fallback key.",
    when_fires: "Running on Linux or Windows with local encrypted secrets present and no usable local \
         data-key source.",
    remediation: "Unlock Secret Service/Credential Manager, repair the OS secure store, or restore \
         .vault-fallback-key in the LPM home from backup if this machine has not been promoted yet.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Policy extensions
// ──────────────────────────────────────────────────────────────────

pub static POLICY_EXTENSIONS_NOT_CONFIGURED: CheckEntry = CheckEntry {
    code: crate::commands::policy::POLICY_EXTENSIONS_NOT_CONFIGURED_CODE,
    name: "Policy extensions",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "No install-time policy extensions are active in `~/.lpm/config.toml`.",
    when_fires: "The `[policy.extensions]` table is absent or every entry is disabled.",
    remediation: "No action. Configure `[policy.extensions.<name>]` to enable a local policy extension.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static POLICY_EXTENSIONS_CONFIGURED: CheckEntry = CheckEntry {
    code: crate::commands::policy::POLICY_EXTENSIONS_CONFIGURED_CODE,
    name: "Policy extensions",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "One or more install-time policy extensions are active.",
    when_fires: "At least one enabled `[policy.extensions.<name>]` entry is present in `~/.lpm/config.toml`.",
    remediation: "Run `lpm policy status` or `lpm policy doctor` for details.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static POLICY_EXTENSION_REPORT_MODE: CheckEntry = CheckEntry {
    code: crate::commands::policy::POLICY_EXTENSION_REPORT_MODE_CODE,
    name: "Policy extension",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "A configured policy extension is report-only.",
    when_fires: "An enabled `[policy.extensions.<name>]` entry has `mode = \"report\"`.",
    remediation: "Switch to `mode = \"enforce\"` when the policy is ready to block installs.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static POLICY_EXTENSION_COMMAND_UNAVAILABLE: CheckEntry = CheckEntry {
    code: crate::commands::policy::POLICY_EXTENSION_COMMAND_UNAVAILABLE_CODE,
    name: "Policy extension",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "A configured policy extension command cannot be found or executed.",
    when_fires: "The command program is missing, not a file, or not executable on this host.",
    remediation: "Fix `[policy.extensions.<name>].command` or install the referenced executable.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static POLICY_EXTENSION_CONFIG_INVALID: CheckEntry = CheckEntry {
    code: crate::commands::policy::POLICY_EXTENSION_CONFIG_INVALID_CODE,
    name: "Policy extensions",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "Policy extension configuration is malformed.",
    when_fires: "`~/.lpm/config.toml` cannot be read as a policy extension config or uses unsupported policy extension fields.",
    remediation: "Fix the `[policy.extensions]` table, then rerun `lpm policy doctor`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Project state
// ──────────────────────────────────────────────────────────────────

pub static PACKAGE_JSON_PRESENT: CheckEntry = CheckEntry {
    code: "package_json_present",
    name: "package.json",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A readable `package.json` exists in the project directory.",
    when_fires: "`<project>/package.json` is a regular file.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static PACKAGE_JSON_MISSING: CheckEntry = CheckEntry {
    code: "package_json_missing",
    name: "package.json",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "No `package.json` exists in the project directory.",
    when_fires: "The directory doctor checks has no `package.json`: the nearest one with a `package.json` or `lpm.json`, else the current directory.",
    remediation: "Run `lpm init` in the project root.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static PACKAGE_JSON_INVALID: CheckEntry = CheckEntry {
    code: "package_json_invalid",
    name: "package.json",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "The project manifest exists but cannot be read as a supported package.json file.",
    when_fires: "package.json is not a readable regular file, exceeds the configuration size cap, or contains invalid JSON/schema data.",
    remediation: "Repair package.json, then rerun lpm doctor.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LINKER_MODE_RESOLVED: CheckEntry = CheckEntry {
    code: "linker_mode_resolved",
    name: "Linker mode",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "Reports the LinkerMode the install pipeline would resolve to plus which surface in the precedence chain produced it (CLI flag / env var / package.json / global config / workspace auto-detected / default).",
    when_fires: "Always — runs after `package.json` is read so the resolution chain reflects the manifest's `lpm.linker` setting.",
    remediation: "No action — informational. To change the result, set one of the higher-precedence surfaces (e.g. `--linker=isolated`, `LPM_LINKER`, `package.json > lpm > linker`).",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_MODULES_ISOLATED_HEALTHY: CheckEntry = CheckEntry {
    code: "node_modules_isolated_healthy",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`node_modules/` exists and is backed by an isolated `.lpm/wrappers/` store.",
    when_fires: "Default linker layout is intact.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_MODULES_HOISTED_HEALTHY: CheckEntry = CheckEntry {
    code: "node_modules_hoisted_healthy",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`node_modules/` exists and uses the hoisted layout.",
    when_fires: "User opted into `--linker=hoisted` and the layout is intact.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_MODULES_VIRTUAL_HEALTHY: CheckEntry = CheckEntry {
    code: "node_modules_virtual_healthy",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`node_modules/` symlinks point into the active global virtual store.",
    when_fires: "The active store version uses the virtual-store layout and its project links are intact.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_MODULES_SYMLINKED: CheckEntry = CheckEntry {
    code: "node_modules_symlinked",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "The project-level `node_modules` path is a symlink or directory junction, which LPM does not write through.",
    when_fires: "`<project>/node_modules` resolves through a symlink or directory junction instead of being a real directory.",
    remediation: "Run `lpm doctor --fix` to replace only the link entry. Then run `lpm install`. You can also remove the link manually.",
    possible_severities: &[Severity::Fail],
    auto_fix: Some(DoctorFix::ReplaceNodeModulesLink),
};

pub static V2_STORE_ORPHANS: CheckEntry = CheckEntry {
    code: "v2_store_orphans",
    name: "virtual store",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "The v2 or v3 store has entries no longer reachable from any registered project.",
    when_fires: "After projects are deleted or move on disk; virtual stores grow across all projects on the machine until pruned.",
    remediation: "Run `lpm cache prune` for a dry-run preview, then `lpm cache prune --apply` to remove orphans.",
    possible_severities: &[Severity::Pass, Severity::Warn],
    auto_fix: Some(DoctorFix::PruneStore),
};

pub static STORE_ORPHAN_ANALYSIS_UNAVAILABLE: CheckEntry = CheckEntry {
    code: "store_orphan_analysis_unavailable",
    name: "virtual store",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "Virtual-store reachability could not be established from the known-projects registry.",
    when_fires: "The known-projects registry is missing, corrupt, or unreadable, or the store scan fails.",
    remediation: "Repair the known-projects registry or run `lpm cache prune --project <path>` for an explicit project.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static NODE_MODULES_INCOMPLETE: CheckEntry = CheckEntry {
    code: "node_modules_incomplete",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "One or more declared direct dependencies are missing or broken in `node_modules/`.",
    when_fires: "A dependency listed in `package.json` is absent or a dangling link under `node_modules/`.",
    remediation: "Run `lpm install` (or `lpm doctor --fix`) to restore the missing dependencies.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static NODE_MODULES_MIXED_LAYOUT: CheckEntry = CheckEntry {
    code: "node_modules_mixed_layout",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "Both isolated and hoisted layout state are present in `node_modules/`.",
    when_fires: "A linker mode switch left stale state behind.",
    remediation: "Re-run `lpm install` to converge on the configured linker layout.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static NODE_MODULES_NO_STORE: CheckEntry = CheckEntry {
    code: "node_modules_no_store",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`node_modules/` exists but no LPM CLI-owned store is present.",
    when_fires: "A non-LPM CLI tool wrote `node_modules/` (npm / pnpm / yarn / bun).",
    remediation: "Run `lpm install` to rebuild the layout under LPM CLI ownership.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static NODE_MODULES_LEGACY_LAYOUT: CheckEntry = CheckEntry {
    code: "node_modules_legacy_layout",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "An older LPM CLI layout is on disk and a one-time migration is pending.",
    when_fires: "Legacy `node_modules/.lpm/` or `node_modules/.lpm-metadata.json` populated; the new `.lpm/wrappers/` is empty.",
    remediation: "Run `lpm install` to migrate to the current layout.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static NODE_MODULES_MISSING: CheckEntry = CheckEntry {
    code: "node_modules_missing",
    name: "node_modules",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`node_modules/` is missing — dependencies have not been installed.",
    when_fires: "The project has `package.json` but no `node_modules/`.",
    remediation: "Run `lpm install`.",
    possible_severities: &[Severity::Fail],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static LOCKFILE_PRESENT: CheckEntry = CheckEntry {
    code: "lockfile_present",
    name: "Lockfile",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`lpm.lock` is present at the project root.",
    when_fires: "TOML lockfile is on disk.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static LOCKFILE_MISSING: CheckEntry = CheckEntry {
    code: "lockfile_missing",
    name: "Lockfile",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "No `lpm.lock` was found at the project root.",
    when_fires: "Project has dependencies declared but no lockfile generated.",
    remediation: "Run `lpm install` — it generates the lockfile alongside `node_modules/`.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static LOCKFILE_CORRUPT: CheckEntry = CheckEntry {
    code: "lockfile_corrupt",
    name: "Lockfile",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "An lpm.lock file exists but cannot be read as a valid lockfile.",
    when_fires: "The authoritative TOML lockfile is unreadable, malformed, or uses an unsupported schema.",
    remediation: "Restore or repair lpm.lock, or regenerate it with lpm install after reviewing the dependency changes.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LOCKFILE_BINARY_OBSOLETE: CheckEntry = CheckEntry {
    code: "lockfile_binary_obsolete",
    name: "Binary lockfile",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "An `lpm.lockb` from an earlier LPM CLI is on disk. LPM CLI no longer reads or writes it.",
    when_fires: "`lpm.lockb` exists beside `lpm.lock`.",
    remediation: "Run `lpm doctor --fix` or `lpm install` to remove it, then commit the removal.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::RemoveObsoleteBinaryLockfile),
};

pub static PROJECT_STATE_UNTRACKED: CheckEntry = CheckEntry {
    code: "project_state_untracked",
    name: ".lpm state",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "Git tracks nothing in the project's `.lpm` directory that belongs to the machine.",
    when_fires: "The project is in a Git repository with a `.lpm` directory and none of its files are tracked, other than the dependencies a deploy output's `.lpm` commits: its `.gitignore`, `store/`, and `deploy-workspace/`.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static PROJECT_STATE_TRACKED: CheckEntry = CheckEntry {
    code: "project_state_tracked",
    name: ".lpm state",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "Git tracks files in `.lpm`, which holds machine-local state such as install checkpoints, trust snapshots, certificates, and tunnel captures.",
    when_fires: "`git ls-files` lists files under the project's `.lpm` directory, under any spelling the file system takes for it, other than the dependencies a deploy output's `.lpm` commits: its `.gitignore`, `store/`, and `deploy-workspace/`.",
    remediation: "Run the `git rm --cached` command the warning names, then commit. `.lpm` ignores itself, so the files stay out of later commits. In a deploy output, the command leaves the committed dependencies alone.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static ROOT_GITIGNORE_IGNORES_LPM: CheckEntry = CheckEntry {
    code: "root_gitignore_ignores_lpm",
    name: "Project .gitignore",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A regular `.gitignore` covering the project (local or unanchored ancestor up to the Git repository root) ignores `.lpm/`, keeping tools such as Prettier from formatting or linting LPM's local state files.",
    when_fires: "The project is in a Git repository and its `.gitignore` hierarchy includes an effective rule ignoring `.lpm/`.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static ROOT_GITIGNORE_MISSING_LPM: CheckEntry = CheckEntry {
    code: "root_gitignore_missing_lpm",
    name: "Project .gitignore",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "No effective regular `.gitignore` rule covers this project's `.lpm/` directory (or `.gitignore` is a symlink, which Git ignores). Although `.lpm/.gitignore` keeps LPM state out of Git, tools such as Prettier may still inspect `.lpm/*.json`.",
    when_fires: "The project is in a Git repository (not a deploy output) and its `.gitignore` hierarchy does not cover `.lpm/`, or relies on a symlinked `.gitignore`.",
    remediation: "Add `.lpm/` to a regular `.gitignore` covering the project.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static DEPLOY_OUTPUT_DEPENDENCIES_COMMITTABLE: CheckEntry = CheckEntry {
    code: "deploy_output_dependencies_committable",
    name: "Deploy output",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "Git ignores none of the files a deploy output's dependencies are: `node_modules`, `.lpm/store`, and `.lpm/deploy-workspace`, each asked of the repository that commits it, the output's or one of `.lpm`'s own.",
    when_fires: "The project is a deploy output in a Git work tree, or its `.lpm` is a repository of its own, and `git ls-files --others --ignored --exclude-standard` in each lists nothing under those paths.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static DEPLOY_OUTPUT_DEPENDENCIES_IGNORED: CheckEntry = CheckEntry {
    code: "deploy_output_dependencies_ignored",
    name: "Deploy output",
    category: Category::ProjectState,
    tier: Tier::Extended,
    description: "Git ignores files a deploy output's dependencies are, or the whole output, so a commit of the output leaves them out and a clone can't load them.",
    when_fires: "The project is a deploy output in a Git work tree, or its `.lpm` is a repository of its own, and a rule Git reads ignores files under `node_modules`, `.lpm/store`, or `.lpm/deploy-workspace`: a `.gitignore` a dependency brought, or any rule once the output's own `.gitignore` no longer takes them back; or a rule above the output ignores the output as a whole.",
    remediation: "Run the `git add -f` commands the warning names, one for each repository, then commit; for an output ignored as a whole, change the rule the warning names.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static DEPS_SYNC_CLEAN: CheckEntry = CheckEntry {
    code: "deps_sync_clean",
    name: "Dependencies",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`lpm.lock` and `package.json` agree on the declared dependency set.",
    when_fires: "No drift between manifest deps and lockfile entries.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static DEPS_SYNC_DRIFT: CheckEntry = CheckEntry {
    code: "deps_sync_drift",
    name: "Dependencies",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "`lpm.lock` and `package.json` disagree — manifest changes have not been resolved.",
    when_fires: "Declared deps were added or removed without rerunning `lpm install`.",
    remediation: "Run `lpm install` to reconcile.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallProject),
};

pub static WORKSPACE_MEMBER_SYMLINK_SKIPPED: CheckEntry = CheckEntry {
    code: "workspace_member_symlink_skipped",
    name: "Workspace members",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A symlinked directory matching workspace globs was skipped during discovery.",
    when_fires: "A workspace member path is a symlink rather than a real directory inside the workspace root.",
    remediation: "Move the package into the workspace at a real directory path or reference it with a `link:` dependency.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static LOCAL_SOURCE_DIR_OK: CheckEntry = CheckEntry {
    code: "local_source_dir_ok",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` dependency points at a directory with a readable `package.json`, or a `link:` dependency at a directory.",
    when_fires: "All resolved local source paths are healthy directories.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static LOCAL_SOURCE_TARBALL_OK: CheckEntry = CheckEntry {
    code: "local_source_tarball_ok",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` dependency points at a readable tarball.",
    when_fires: "Tarball file exists and is readable.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static LOCAL_SOURCE_DIR_NO_PKG: CheckEntry = CheckEntry {
    code: "local_source_dir_no_pkg",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` dependency points at a directory with no `package.json`.",
    when_fires: "Resolved local source path lacks the manifest LPM CLI needs to install it.",
    remediation: "Add `package.json` to the local path or update the dep target.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LOCAL_SOURCE_INVALID_TYPE: CheckEntry = CheckEntry {
    code: "local_source_invalid_type",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` / `link:` dependency points at an unexpected file type.",
    when_fires: "Resolved path is e.g. a socket or device — neither a tarball nor a directory.",
    remediation: "Re-target the dependency at a directory or a tarball file.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LOCAL_SOURCE_LINK_TO_FILE: CheckEntry = CheckEntry {
    code: "local_source_link_to_file",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `link:` dependency points at a regular file rather than a directory.",
    when_fires: "`link:` resolved to a non-directory target, or to a path through a regular file.",
    remediation: "`link:` must reference a project directory; switch to `file:` for tarballs.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LOCAL_SOURCE_LINK_MISSING: CheckEntry = CheckEntry {
    code: "local_source_link_missing",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `link:` dependency points at a folder that doesn't exist yet.",
    when_fires: "The `link:` target is missing. Installs link it anyway, and it resolves once the folder exists; under store v1 (`LPM_STORE_VERSION=v1`) the install fails instead, or skips the dependency when it is optional.",
    remediation: "Create the folder or fix the path in package.json; with store v1, do so before installing.",
    possible_severities: &[Severity::Warn, Severity::Fail],
    auto_fix: None,
};

pub static LOCAL_SOURCE_EMPTY_PATH: CheckEntry = CheckEntry {
    code: "local_source_empty_path",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` / `link:` dependency names no path.",
    when_fires: "The specifier is a bare `file:` or `link:`, which install refuses.",
    remediation: "Add the path after `file:` or `link:` in package.json.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LOCAL_SOURCE_UNREADABLE: CheckEntry = CheckEntry {
    code: "local_source_unreadable",
    name: "Local sources",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A `file:` / `link:` dependency target could not be read.",
    when_fires: "Permission denied, broken symlink, or the path was deleted between resolution and probe.",
    remediation: "Restore the target path or fix permissions; rerun `lpm install`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// lpm.json
// ──────────────────────────────────────────────────────────────────

pub static LPM_JSON_VALID: CheckEntry = CheckEntry {
    code: "lpm_json_valid",
    name: "lpm.json",
    category: Category::LpmJson,
    tier: Tier::Fast,
    description: "`lpm.json` exists and parses against the strict schema.",
    when_fires: "Schema validation succeeded.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static LPM_JSON_SCHEMA_WARNINGS: CheckEntry = CheckEntry {
    code: "lpm_json_schema_warnings",
    name: "lpm.json",
    category: Category::LpmJson,
    tier: Tier::Fast,
    description: "`lpm.json` contained unknown keys or off-schema fields.",
    when_fires: "Validator surfaced unknown keys (error) or off-schema warnings.",
    remediation: "Inspect the listed fields and align with the documented schema.",
    possible_severities: &[Severity::Warn, Severity::Fail],
    auto_fix: None,
};

pub static LPM_JSON_INVALID_SYNTAX: CheckEntry = CheckEntry {
    code: "lpm_json_invalid_syntax",
    name: "lpm.json",
    category: Category::LpmJson,
    tier: Tier::Fast,
    description: "`lpm.json` is not valid JSON.",
    when_fires: "JSON parser raised a syntax error.",
    remediation: "Fix the JSON syntax error reported in `detail`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LPM_JSON_NOT_OBJECT: CheckEntry = CheckEntry {
    code: "lpm_json_not_object",
    name: "lpm.json",
    category: Category::LpmJson,
    tier: Tier::Fast,
    description: "`lpm.json`'s top-level value is not an object.",
    when_fires: "Top level is an array, scalar, or null.",
    remediation: "Replace with a JSON object literal `{ ... }`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LPM_JSON_UNREADABLE: CheckEntry = CheckEntry {
    code: "lpm_json_unreadable",
    name: "lpm.json",
    category: Category::LpmJson,
    tier: Tier::Fast,
    description: "`lpm.json` could not be read from disk.",
    when_fires: "Permission denied or unexpected I/O error.",
    remediation: "Fix file permissions; rerun doctor.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Runtime
// ──────────────────────────────────────────────────────────────────

pub static NODE_ENGINE_COMPATIBLE: CheckEntry = CheckEntry {
    code: "node_engine_compatible",
    name: "Node.js engine compatibility",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "The selected managed or trusted system Node satisfies package.json > engines.node.",
    when_fires: "A Node engine constraint is declared and the selected managed or trusted system Node satisfies it.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_ENGINE_MISMATCH: CheckEntry = CheckEntry {
    code: "node_engine_mismatch",
    name: "Node.js engine compatibility",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "The selected managed or trusted system Node does not satisfy package.json > engines.node.",
    when_fires: "A Node engine constraint is declared and the selected managed or trusted system Node violates it.",
    remediation: "Select a compatible runtime, relax engines.node, or disable engine strictness in project or user configuration.",
    possible_severities: &[Severity::Fail, Severity::Warn],
    auto_fix: None,
};

pub static NODE_MANAGED_MATCH: CheckEntry = CheckEntry {
    code: "node_managed_match",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "A managed Node install matches the pinned spec.",
    when_fires: "`lpm.json > runtime.node`, `.nvmrc`, or `.node-version` resolves to an installed version.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_PINNED_UNMET: CheckEntry = CheckEntry {
    code: "node_pinned_unmet",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "Project pins a Node version but no matching managed install is selected.",
    when_fires: "Pin found, but no managed install matches; the trusted system Node may differ in patch / minor.",
    remediation: "Run `lpm use node@<version>` to install and pin the managed version.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallNodeSpec),
};

pub static NODE_MISSING_PINNED: CheckEntry = CheckEntry {
    code: "node_missing_pinned",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "Project pins a Node version and trusted system PATH cannot resolve Node.",
    when_fires: "Pin found; no Node is reachable through the trusted system PATH.",
    remediation: "Run `lpm use node@<version>` to install the pinned version.",
    possible_severities: &[Severity::Fail],
    auto_fix: Some(DoctorFix::InstallNodeSpec),
};

pub static NODE_SYSTEM_UNPINNED: CheckEntry = CheckEntry {
    code: "node_system_unpinned",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "No Node version is pinned; a Node was found on trusted system PATH.",
    when_fires: "Project does not declare `runtime.node`, `.nvmrc`, or `.node-version`, and trusted system PATH resolves Node.",
    remediation: "Optional: pin a Node version via `lpm.json > runtime.node` for reproducibility.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NODE_MISSING_UNPINNED: CheckEntry = CheckEntry {
    code: "node_missing_unpinned",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "No Node version is pinned and trusted system PATH cannot resolve Node.",
    when_fires: "No Node is reachable through the trusted system PATH.",
    remediation: "Install Node via `lpm use node@22` (or your preferred version).",
    possible_severities: &[Severity::Fail],
    auto_fix: Some(DoctorFix::InstallNode22),
};

pub static BUN_MANAGED_MATCH: CheckEntry = CheckEntry {
    code: "bun_managed_match",
    name: "Bun",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "A managed Bun install matches the pinned spec.",
    when_fires: "`lpm.json > runtime.bun` resolves to an installed version.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static BUN_PINNED_UNMET: CheckEntry = CheckEntry {
    code: "bun_pinned_unmet",
    name: "Bun",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "Project pins a Bun version but no managed Bun install matches.",
    when_fires: "Pin found in `lpm.json > runtime.bun`, but no managed install matches; system Bun may differ.",
    remediation: "Run `lpm use bun@<version>` to install and pin the managed version.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::InstallBunSpec),
};

pub static BUN_MISSING_PINNED: CheckEntry = CheckEntry {
    code: "bun_missing_pinned",
    name: "Bun",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "Project pins a Bun version and no Bun is reachable.",
    when_fires: "Pin found in `lpm.json > runtime.bun`; no system or managed Bun available.",
    remediation: "Run `lpm use bun@<version>` to install the pinned version.",
    possible_severities: &[Severity::Fail],
    auto_fix: Some(DoctorFix::InstallBunSpec),
};

// ──────────────────────────────────────────────────────────────────
// Tunnel
// ──────────────────────────────────────────────────────────────────

pub static TUNNEL_ACTIVE: CheckEntry = CheckEntry {
    code: "tunnel_active",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "The configured tunnel domain is claimed by your account and responds to a request.",
    when_fires: "Ownership lookup succeeds, and the reachability request returns a status other than 404.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static TUNNEL_IDLE: CheckEntry = CheckEntry {
    code: "tunnel_idle",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "The configured tunnel domain is claimed by your account, but no tunnel is active.",
    when_fires: "Ownership lookup succeeds, and the reachability request returns 404.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static TUNNEL_UNAUTHENTICATED: CheckEntry = CheckEntry {
    code: "tunnel_unauthenticated",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "A tunnel domain is configured but the user is not authenticated to verify ownership.",
    when_fires: "Tunnel domain set, no auth token available — informational only.",
    remediation: "Run `lpm login` to verify ownership.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static TUNNEL_UNVERIFIED: CheckEntry = CheckEntry {
    code: "tunnel_unverified",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "The registry request for tunnel domain ownership failed.",
    when_fires: "The registry ownership request fails.",
    remediation: "Run `lpm health`. Then run `lpm doctor` again.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_NOT_CLAIMED: CheckEntry = CheckEntry {
    code: "tunnel_not_claimed",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "The configured tunnel domain is not claimed by this account.",
    when_fires: "Registry reports no claim for the domain on this user.",
    remediation: "Run `lpm tunnel claim <domain>` (Pro/Org) or change the domain.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::ClaimTunnel),
};

pub static TUNNEL_OWNED_BY_OTHER: CheckEntry = CheckEntry {
    code: "tunnel_owned_by_other",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "The configured tunnel domain is claimed by a different account.",
    when_fires: "Registry reports the domain belongs to another user.",
    remediation: "Choose a different domain; the current claim is held elsewhere.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_UNREACHABLE: CheckEntry = CheckEntry {
    code: "tunnel_unreachable",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Your account owns the configured tunnel domain, but the domain did not respond.",
    when_fires: "Ownership lookup succeeds, but the HTTPS reachability request fails.",
    remediation: "Examine DNS and tunnel state. Then run `lpm doctor` again.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_UNKNOWN_BASE: CheckEntry = CheckEntry {
    code: "tunnel_unknown_base",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Configured tunnel domain uses a base domain the LPM.dev Registry does not recognize.",
    when_fires: "`lpm.json > tunnel.domain` ends in a base other than `lpm.fyi` / `lpm.llc`.",
    remediation: "Use one of the supported base domains, or contact the LPM.dev Registry team to add a new one.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_DOMAIN_NO_DOT: CheckEntry = CheckEntry {
    code: "tunnel_domain_no_dot",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Configured tunnel domain has no dot separating subdomain from base.",
    when_fires: "Domain has no `.` (e.g. `myapp` instead of `myapp.lpm.fyi`).",
    remediation: "Set the full domain: `<subdomain>.lpm.fyi` or `<subdomain>.lpm.llc`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_DOMAIN_EMPTY_LABEL: CheckEntry = CheckEntry {
    code: "tunnel_domain_empty_label",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Configured tunnel domain has an empty label (e.g., `..lpm.fyi`).",
    when_fires: "Adjacent dots in the configured domain.",
    remediation: "Remove the empty label.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_DOMAIN_LABEL_TOO_LONG: CheckEntry = CheckEntry {
    code: "tunnel_domain_label_too_long",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "A label in the configured tunnel domain exceeds 63 characters (DNS limit).",
    when_fires: "DNS label too long.",
    remediation: "Shorten the offending label.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_DOMAIN_TOO_LONG: CheckEntry = CheckEntry {
    code: "tunnel_domain_too_long",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Total tunnel domain length exceeds the DNS limit.",
    when_fires: "Domain longer than 253 characters.",
    remediation: "Shorten the domain.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_SUBDOMAIN_LENGTH: CheckEntry = CheckEntry {
    code: "tunnel_subdomain_length",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Tunnel subdomain length is outside the allowed range.",
    when_fires: "Subdomain too short or too long for the LPM.dev Registry regex.",
    remediation: "Pick a subdomain between the documented bounds.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_SUBDOMAIN_CHARS: CheckEntry = CheckEntry {
    code: "tunnel_subdomain_chars",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Tunnel subdomain contains characters outside the allowed alphabet.",
    when_fires: "Non-`[a-z0-9-]` characters in the subdomain.",
    remediation: "Use only lowercase letters, digits, and hyphens.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TUNNEL_SUBDOMAIN_HYPHEN: CheckEntry = CheckEntry {
    code: "tunnel_subdomain_hyphen",
    name: "Tunnel",
    category: Category::Tunnel,
    tier: Tier::Extended,
    description: "Tunnel subdomain starts or ends with a hyphen.",
    when_fires: "Leading or trailing `-` in the subdomain.",
    remediation: "Subdomains must start and end with an alphanumeric character.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Code quality
// ──────────────────────────────────────────────────────────────────

pub static LINT_CLEAN: CheckEntry = CheckEntry {
    code: "lint_clean",
    name: "Lint (oxlint)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxlint reports no issues for the project.",
    when_fires: "Oxlint installed and exited with no errors or warnings.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static LINT_WARNINGS: CheckEntry = CheckEntry {
    code: "lint_warnings",
    name: "Lint (oxlint)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxlint reported warnings for the project.",
    when_fires: "Lint run produced warning-level findings.",
    remediation: "Run `lpm lint` to inspect, then address.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static LINT_ERRORS: CheckEntry = CheckEntry {
    code: "lint_errors",
    name: "Lint (oxlint)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxlint reported errors for the project.",
    when_fires: "Lint run produced error-level findings.",
    remediation: "Run `lpm lint` and fix the reported errors.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LINT_UNPARSEABLE: CheckEntry = CheckEntry {
    code: "lint_unparseable",
    name: "Lint (oxlint)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxlint output could not be parsed by doctor.",
    when_fires: "Doctor's output parser failed on the lint result.",
    remediation: "Run `lpm lint` directly to see the raw output.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static LINT_PROBE_FAILED: CheckEntry = CheckEntry {
    code: "lint_probe_failed",
    name: "Lint (oxlint)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "The trusted Oxlint binary could not complete the diagnostic probe.",
    when_fires: "Oxlint cannot start, exceeds the deadline, or cannot be reaped.",
    remediation: "Run `lpm lint` directly; reinstall Oxlint if the binary cannot start.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static FMT_CLEAN: CheckEntry = CheckEntry {
    code: "fmt_clean",
    name: "Format (oxfmt)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxfmt reports the project formatting is clean.",
    when_fires: "`oxfmt --list-different --no-error-on-unmatched-pattern .` exited cleanly.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static FMT_UNFORMATTED: CheckEntry = CheckEntry {
    code: "fmt_unformatted",
    name: "Format (oxfmt)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxfmt found files that need reformatting.",
    when_fires: "`oxfmt --list-different` exited 1 with unformatted file paths.",
    remediation: "Run `lpm fmt` to apply formatting.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::FormatProject),
};

pub static FMT_OTHER_ISSUE: CheckEntry = CheckEntry {
    code: "fmt_other_issue",
    name: "Format (oxfmt)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "Oxfmt reported a non-format issue (parse error, config error, etc.).",
    when_fires: "Oxfmt exited with an error not classified as plain unformatted code.",
    remediation: "Run `lpm fmt --check` to see the raw oxfmt output.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static FMT_PROBE_FAILED: CheckEntry = CheckEntry {
    code: "fmt_probe_failed",
    name: "Format (oxfmt)",
    category: Category::CodeQuality,
    tier: Tier::Extended,
    description: "The trusted Oxfmt binary could not complete the diagnostic probe.",
    when_fires: "Oxfmt cannot start, exceeds the deadline, or cannot be reaped.",
    remediation: "Run `lpm fmt --check` directly; reinstall Oxfmt if the binary cannot start.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// TypeScript
// ──────────────────────────────────────────────────────────────────

pub static TYPESCRIPT_HEALTHY: CheckEntry = CheckEntry {
    code: "typescript_healthy",
    name: "TypeScript",
    category: Category::TypeScript,
    tier: Tier::Extended,
    description: "Project-local `tsc` resolves through the `node_modules/.bin` chain.",
    when_fires: "A `tsconfig.json`-owning directory has the local typescript install reachable.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static TYPESCRIPT_MISSING_FOR_TSCONFIG: CheckEntry = CheckEntry {
    code: "typescript_missing_for_tsconfig",
    name: "TypeScript",
    category: Category::TypeScript,
    tier: Tier::Extended,
    description: "`tsc` is reachable only via the system `PATH`; no project-local install.",
    when_fires: "A `tsconfig.json`-owning directory has no `node_modules/.bin/tsc` but the system `PATH` provides one.",
    remediation: "Run `lpm install -D typescript` so editor + CI use the same version.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static TYPESCRIPT_UNAVAILABLE: CheckEntry = CheckEntry {
    code: "typescript_unavailable",
    name: "TypeScript",
    category: Category::TypeScript,
    tier: Tier::Extended,
    description: "`tsc` is not reachable for a `tsconfig.json`-owning directory.",
    when_fires: "Neither `node_modules/.bin/tsc` nor a system `tsc` is present.",
    remediation: "Run `lpm install -D typescript` (or `lpm install` if `typescript` is already declared).",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Plugin
// ──────────────────────────────────────────────────────────────────

pub static PLUGIN_UP_TO_DATE: CheckEntry = CheckEntry {
    code: "plugin_up_to_date",
    name: "Plugin",
    category: Category::Plugin,
    tier: Tier::Extended,
    description: "An installed plugin is at the latest known version.",
    when_fires: "Latest probe matched the installed version.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static PLUGIN_UPDATE_AVAILABLE: CheckEntry = CheckEntry {
    code: "plugin_update_available",
    name: "Plugin",
    category: Category::Plugin,
    tier: Tier::Extended,
    description: "A newer version of an installed plugin is available upstream.",
    when_fires: "Upstream probe returned a higher version than the installed one.",
    remediation: "Run `lpm plugin update <name>` to update.",
    possible_severities: &[Severity::Warn],
    auto_fix: Some(DoctorFix::UpdatePlugin),
};

pub static PLUGIN_UPDATE_CHECK_FAILED: CheckEntry = CheckEntry {
    code: "plugin_update_check_failed",
    name: "Plugin",
    category: Category::Plugin,
    tier: Tier::Extended,
    description: "The installed plugin is trusted, but its upstream release could not be checked.",
    when_fires: "The bounded upstream release request fails or returns invalid release metadata.",
    remediation: "Check GitHub connectivity or credentials, then rerun `lpm doctor --all`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Workspace
// ──────────────────────────────────────────────────────────────────

pub static WORKSPACE_ACYCLIC: CheckEntry = CheckEntry {
    code: "workspace_acyclic",
    name: "Workspace",
    category: Category::Workspace,
    tier: Tier::Fast,
    description: "No dependency cycles among workspace members.",
    when_fires: "Topological order computed cleanly.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static WORKSPACE_CYCLE: CheckEntry = CheckEntry {
    code: "workspace_cycle",
    name: "Workspace",
    category: Category::Workspace,
    tier: Tier::Fast,
    description: "A dependency cycle exists among workspace members.",
    when_fires: "Topology computation detected a cycle.",
    remediation: "Break the cycle by removing or restructuring the offending workspace dep.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static WORKSPACE_DISCOVERY_FAILED: CheckEntry = CheckEntry {
    code: "workspace_discovery_failed",
    name: "Workspace graph",
    category: Category::Workspace,
    tier: Tier::Fast,
    description: "The workspace root or one of its member manifests could not be discovered safely.",
    when_fires: "Workspace configuration, root metadata, or a member package manifest is unreadable or malformed.",
    remediation: "Repair the reported workspace file, then rerun lpm doctor.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Global installs
// ──────────────────────────────────────────────────────────────────

pub static GLOBAL_MANIFEST_VALID: CheckEntry = CheckEntry {
    code: "global_manifest_valid",
    name: "Global manifest",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/global/manifest.toml` contains valid TOML and valid global install records.",
    when_fires: "The manifest exists, parses as TOML, uses a supported schema, and passes structural validation.",
    remediation: "No action is necessary.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_MANIFEST_ABSENT: CheckEntry = CheckEntry {
    code: "global_manifest_absent",
    name: "Global manifest",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "The global install manifest does not exist.",
    when_fires: "`~/.lpm/global/manifest.toml` does not exist.",
    remediation: "No action is necessary.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_MANIFEST_CORRUPT: CheckEntry = CheckEntry {
    code: "global_manifest_corrupt",
    name: "Global manifest",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "LPM cannot read `~/.lpm/global/manifest.toml` as a supported TOML manifest.",
    when_fires: "The file is unreadable, is not valid UTF-8 or TOML, or uses a newer schema version.",
    remediation: "Repair `~/.lpm/global/manifest.toml`, or reinstall the affected global packages.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static GLOBAL_MANIFEST_STRUCTURALLY_INVALID: CheckEntry = CheckEntry {
    code: "global_manifest_structurally_invalid",
    name: "Global manifest",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/global/manifest.toml` contains an invalid package, pending recovery, alias, or tombstone record.",
    when_fires: "The manifest parses, but a record fails global install validation.",
    remediation: "Repair the affected records, or reinstall the affected global packages.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static GLOBAL_BIN_ON_PATH: CheckEntry = CheckEntry {
    code: "global_bin_on_path",
    name: "Global bin on PATH",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/bin` is on the user's `PATH`.",
    when_fires: "Shell `PATH` contains the global bin dir.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_BIN_OFF_PATH: CheckEntry = CheckEntry {
    code: "global_bin_off_path",
    name: "Global bin on PATH",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/bin` is not on the user's `PATH`.",
    when_fires: "Global installs exist but their shims won't be found.",
    remediation: "Add `~/.lpm/bin` to your shell PATH (see `lpm install --global` notes).",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static GLOBAL_SHIMS_CLEAN: CheckEntry = CheckEntry {
    code: "global_shims_clean",
    name: "Orphaned shims",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Every shim in `~/.lpm/bin` belongs to a recorded global install.",
    when_fires: "No orphan shim files.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_SHIMS_NO_DIR: CheckEntry = CheckEntry {
    code: "global_shims_no_dir",
    name: "Orphaned shims",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Global bin directory does not yet exist.",
    when_fires: "No globals installed.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_SHIMS_ORPHANS: CheckEntry = CheckEntry {
    code: "global_shims_orphans",
    name: "Orphaned shims",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Files exist in `~/.lpm/bin` without a matching manifest entry.",
    when_fires: "Shim file present but no global install owns it.",
    remediation: "Remove the orphan files, or run `lpm install --global` to re-register.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static GLOBAL_SHIMS_UNREADABLE: CheckEntry = CheckEntry {
    code: "global_shims_unreadable",
    name: "Orphaned shims",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Global bin directory could not be enumerated.",
    when_fires: "Permission denied or filesystem error reading `~/.lpm/bin`.",
    remediation: "Fix permissions; rerun doctor.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

/// L37: a manifest-owned shim filename in `~/.lpm/bin` exists but its
/// symlink target does not match the expected
/// `<install-root>/node_modules/.bin/<bin>` shape — stale rollback
/// artifact, same-user PATH hijack, or partial Windows-triple
/// inconsistency. Pre-fix the doctor's shim pass only checked
/// filenames and reported `global_shims_clean` for these.
pub static GLOBAL_SHIM_TARGETS_HEALTHY: CheckEntry = CheckEntry {
    code: "global_shim_targets_healthy",
    name: "Shim targets",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Every manifest-owned shim in `~/.lpm/bin` is a symlink pointing at the expected `<install-root>/node_modules/.bin/<bin>` target.",
    when_fires: "Shim filenames AND targets line up with the manifest.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_SHIM_TARGETS_STALE: CheckEntry = CheckEntry {
    code: "global_shim_targets_stale",
    name: "Shim targets",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "One or more manifest-owned shims in `~/.lpm/bin` have wrong targets — they point at a different install root, a deleted root, or a non-LPM CLI path entirely (potential same-user PATH hijack or stale rollback artifact).",
    when_fires: "Symlink target mismatch, regular-file shim where a symlink was expected, or unreadable shim metadata.",
    remediation: "Re-run `lpm install -g <pkg>` to reclaim the shim, or inspect `~/.lpm/bin/<name>` if the mismatch is unexpected.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

/// L39: the global trusted-dependencies file
/// (`~/.lpm/global/trusted-dependencies.json`) is present and reads
/// cleanly. Reports the approval count.
pub static GLOBAL_TRUSTED_DEPS_VALID: CheckEntry = CheckEntry {
    code: "global_trusted_deps_valid",
    name: "Global trusted dependencies",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/global/trusted-dependencies.json` parses cleanly. Reports the count of approval rows the global install path will project into new globals.",
    when_fires: "Trust file is well-formed.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_TRUSTED_DEPS_ABSENT: CheckEntry = CheckEntry {
    code: "global_trusted_deps_absent",
    name: "Global trusted dependencies",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "No global trusted-dependencies file is present (no host-global lifecycle-script approvals yet).",
    when_fires: "`~/.lpm/global/trusted-dependencies.json` does not exist.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_TRUSTED_DEPS_CORRUPT: CheckEntry = CheckEntry {
    code: "global_trusted_deps_corrupt",
    name: "Global trusted dependencies",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "`~/.lpm/global/trusted-dependencies.json` is unreadable, malformed JSON, or carries a newer schema version this binary does not understand.",
    when_fires: "JSON parse error, schema version above the binary's max, or an I/O failure.",
    remediation: "Inspect and repair, or delete to reset the global trust list (operators re-approving on next `lpm install -g` / `lpm approve-scripts --global`).",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static GLOBAL_INSTALL_ROOTS_EMPTY: CheckEntry = CheckEntry {
    code: "global_install_roots_empty",
    name: "Global install roots",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "No global installs are recorded.",
    when_fires: "Manifest empty or missing.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_INSTALL_ROOTS_HEALTHY: CheckEntry = CheckEntry {
    code: "global_install_roots_healthy",
    name: "Global install roots",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "Every global install root exists and carries a ready marker.",
    when_fires: "All recorded global installs are intact.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static GLOBAL_INSTALL_ROOTS_UNHEALTHY: CheckEntry = CheckEntry {
    code: "global_install_roots_unhealthy",
    name: "Global install roots",
    category: Category::Globals,
    tier: Tier::Extended,
    description: "One or more global install roots are missing or incomplete.",
    when_fires: "Manifest entry references a path that does not exist or has no ready marker.",
    remediation: "Reinstall the affected globals (`lpm install --global <pkg>`).",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Sandbox + script policy
// ──────────────────────────────────────────────────────────────────

pub static SANDBOX_SETUP_REQUIRED: CheckEntry = CheckEntry {
    code: "sandbox_setup_required",
    name: "Sandbox permissions",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "Windows AppContainer scripts need directory metadata permissions that the current user cannot grant.",
    when_fires: "A protected ancestor of the project or temporary directory has no usable sandbox metadata grant.",
    remediation: "Preview with `lpm doctor sandbox-setup`. Include --tool-dir for protected tools. Apply from an administrator terminal for the normal user's SID, then retry without elevation.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SANDBOX_AVAILABLE: CheckEntry = CheckEntry {
    code: "sandbox_available",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "The OS sandbox backend used by lifecycle scripts is available. The default posture is filesystem-write containment + env scrubbing; outbound network denial is the opt-in `strict` mode. Strict-mode coverage is platform-asymmetric: full denial on macOS Seatbelt and Windows AppContainer; on Linux, landlock V4+ covers outbound TCP and seccomp-bpf denies direct UDP / raw / AF_PACKET / AF_NETLINK / AF_UNIX socket creation and datagram socketpairs (preserving stream socketpairs for Node IPC) plus broadcast kill(-1), with Landlock V6+ adding signal/abstract-socket scoping on kernel 6.12+ and V9+ restricting external pathname Unix sockets on kernel 7.1+.",
    when_fires: "Seatbelt (macOS) or Landlock (Linux) is reachable on this host. strict-mode outbound network denial engages only when the user has opted in via `--strict-sandbox` / `--paranoid`, `[sandbox] mode = \"strict\"`, or `LPM_STRICT_SANDBOX=1`.",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

/// On Windows, `lpm-sandbox-helper.exe`, which runs lifecycle scripts in
/// an AppContainer, isn't where lpm looks for it. Lifecycle scripts that
/// need the sandbox don't run, so severity is `Fail`.
pub static SANDBOX_HELPER_MISSING: CheckEntry = CheckEntry {
    code: "sandbox_helper_missing",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "On Windows, the `lpm-sandbox-helper.exe` companion binary that runs lifecycle scripts in an AppContainer (filesystem-write containment, plus outbound-network denial in strict mode) is missing. Without it lpm refuses to run lifecycle scripts unless `--no-sandbox` is passed.",
    when_fires: "Windows host where neither the file `LPM_SANDBOX_HELPER` names nor `lpm-sandbox-helper.exe` beside the running `lpm` exists, or where `LPM_SANDBOX_HELPER` holds a relative path, which lpm refuses as it would resolve against the directory lpm runs in. Typical causes: a damaged npm install of `@lpm-registry/cli-win32-x64` or `@lpm-registry/cli-win32-arm64`, a cargo install of the CLI without the helper, or a manually fetched binary without its companion.",
    remediation: "Reinstall `@lpm-registry/cli` to restore the helper. For a cargo install, install the helper beside lpm with `cargo install --git https://github.com/lpm-dev/rust-client --tag v<version> lpm-sandbox --bin lpm-sandbox-helper`, using the version `lpm --version` reports. For a binary from a GitHub release, save that release's `lpm-sandbox-helper-win32-x64.exe` or, on ARM64, `lpm-sandbox-helper-win32-arm64.exe` beside it as `lpm-sandbox-helper.exe`. If the helper lives elsewhere, set `LPM_SANDBOX_HELPER=<absolute path>`. `--no-sandbox` runs scripts without containment.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

/// doctor surface: strict mode is engaged but the host
/// kernel forced the V1 fallback (landlock V1, filesystem-only — no
/// outbound network denial). Distinct catalog entry from
/// [`SANDBOX_AVAILABLE`] so JSON consumers can detect "containment
/// partially enforced" without parsing the detail prose. Severity is
/// `Warn`: the user opted into strict AND opted into the degraded
/// fallback, so this is a chosen state, not a failure — but it IS a
/// posture they should be aware of on every doctor run.
pub static SANDBOX_DEGRADED: CheckEntry = CheckEntry {
    code: "sandbox_degraded",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "The sandbox is running in the degraded posture (landlock V1 fallback). Filesystem containment is active; the strict-mode outbound network denial the user opted into is NOT enforced because the host kernel is below the V4 floor.",
    when_fires: "User has set `[sandbox] mode = \"strict\"` (or `--strict-sandbox` / `LPM_STRICT_SANDBOX=1`) AND `[sandbox] allow-degraded = true` AND the host kernel is below the landlock V4 floor (6.7).",
    remediation: "Pick one: (a) upgrade the host kernel to 6.7+ and unset `[sandbox] allow-degraded` to get the strict posture you asked for; (b) drop back to the default posture via `lpm config sandbox --set default` (filesystem + env containment, no network denial — the recommended default).",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

/// rework follow-up : the user
/// has persistently disabled the sandbox via
/// `[sandbox] mode = "none"` in `~/.lpm/config.toml` / `./lpm.toml`
/// (typically set by `lpm config sandbox --set none`). Distinct
/// catalog entry from [`SANDBOX_AVAILABLE`] so JSON consumers can
/// detect the disabled state without prose parsing, and distinct
/// from [`SANDBOX_DEGRADED`] which reports a strict-but-fallen-back
/// state. Severity is `Warn`: the user chose this knowingly, so
/// it's not a failure — but it IS a posture they should see on
/// every doctor run.
pub static SANDBOX_DISABLED_BY_USER: CheckEntry = CheckEntry {
    code: "sandbox_disabled_by_user",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "The sandbox is persistently disabled by user config — `[sandbox] mode = \"none\"` in `~/.lpm/config.toml` or `./lpm.toml`. Lifecycle scripts run with no filesystem / env / network containment.",
    when_fires: "User has set `[sandbox] mode = \"none\"` (typically via `lpm config sandbox --set none`).",
    remediation: "If this is unintended, restore the recommended default via `lpm config sandbox --set default` (or `--set strict` for paranoid mode). The disabled posture is the npm-default experience — every lifecycle script gets full host access, including credential env vars.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SANDBOX_CONFIG_APPROVAL_REQUIRED: CheckEntry = CheckEntry {
    code: "sandbox_config_approval_required",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "Sandbox config requests a weaker posture than this machine has approved.",
    when_fires: "A project or user sandbox setting such as `[sandbox] mode = \"none\"` is present, but no matching security approval or unlock is active.",
    remediation: "Approve the change through the suggested `lpm security unlock ...` or `lpm config sandbox --set ...` flow, or restore `[sandbox] mode = \"default\"` / `\"strict\"`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static SANDBOX_KERNEL_TOO_OLD: CheckEntry = CheckEntry {
    code: "sandbox_kernel_too_old",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "Linux kernel is too old to support Landlock at the strict floor (V4 / kernel 6.7+).",
    when_fires: "User has opted into strict mode (via `--strict-sandbox` / `--paranoid` / `[sandbox] mode = \"strict\"` / `LPM_STRICT_SANDBOX=1`) but the host kernel cannot support V4. refuses to run lifecycle scripts under strict on kernels below this floor unless the user has explicitly opted into the degraded posture.",
    remediation: "Pick one: (1) `[sandbox] allow-degraded = true` in `~/.lpm/config.toml` or `./lpm.toml` for the V1 filesystem-only fallback (no outbound network containment); (2) `lpm config sandbox --set default` to drop back to the recommended default posture (filesystem + env containment, network allowed); (3) `lpm install --no-sandbox` for a one-shot escape (or `lpm config sandbox --set none` to persist); (4) upgrade the host kernel to 6.7+.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SANDBOX_LANDLOCK_UNAVAILABLE: CheckEntry = CheckEntry {
    code: "sandbox_landlock_unavailable",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "Linux kernel meets the version floor, but the Landlock LSM is unavailable to this process.",
    when_fires: "The running Linux kernel version is at or above the required floor, yet the Landlock syscall probe failed (for example, CONFIG_SECURITY_LANDLOCK is disabled, Landlock is unavailable under emulation, or a container/LSM restricts it).",
    remediation: "Run on a native host with Landlock enabled (`CONFIG_SECURITY_LANDLOCK=y`), switch to `lpm config sandbox --set default` if strict mode requires ABI V4, or pass `--no-sandbox` for a one-shot escape.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SANDBOX_UNSUPPORTED_PLATFORM: CheckEntry = CheckEntry {
    code: "sandbox_unsupported_platform",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "No supported sandbox backend exists for this platform.",
    when_fires: "Running on a platform other than macOS, Linux and Windows.",
    remediation: "Scripts that require sandbox containment stop. Use a supported host or an approved change to sandbox configuration.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SANDBOX_LPM_HOME_REACHABLE: CheckEntry = CheckEntry {
    code: "sandbox_lpm_home_reachable",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "LPM_HOME is inside a home directory every lifecycle script can reach.",
    when_fires: "LPM_HOME resolves inside `~/.cache`, `~/.node-gyp`, `~/.npm` or `~/.nvm/versions`. A script there could read or rewrite the package store, the local CA key and file-backed credentials, so LPM CLI runs no lifecycle script in the sandbox.",
    remediation: "Move LPM_HOME out of `~/.cache`, `~/.node-gyp`, `~/.npm` and `~/.nvm/versions`, for example back to the default `~/.lpm`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static SANDBOX_PROBE_FAILED: CheckEntry = CheckEntry {
    code: "sandbox_probe_failed",
    name: "Sandbox",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "The sandbox probe errored unexpectedly.",
    when_fires: "Backend reported an error not covered by the more specific codes.",
    remediation: "File a bug with the `detail` text.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Sigstore provenance verification posture
// ──────────────────────────────────────────────────────────────────
//
// Three rows that pin the operator-resolved `EnforceMode` (the
// composed env > [sigstore].verify > default chain). One pass row
// (`deny` — the recommended posture) and two warns (`warn` and
// `off`) so the degraded posture surfaces on every `lpm doctor` run
// even when no install is in flight.

pub static SIGSTORE_VERIFY_ENFORCED: CheckEntry = CheckEntry {
    code: "sigstore_verify_enforced",
    name: "Sigstore verify",
    category: Category::Provenance,
    tier: Tier::Fast,
    description: "When verification runs, a rejected attestation stops the install or approval. \
         This result does not examine verification scope or fetch availability.",
    when_fires: "Resolved enforce-mode is `deny` (the default, or explicitly set via \
         `LPM_PROVENANCE_ENFORCE=deny` or `[sigstore] verify = \"deny\"`).",
    remediation: "No action — informational pass.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static SIGSTORE_VERIFY_WARN_MODE: CheckEntry = CheckEntry {
    code: "sigstore_verify_warn_mode",
    name: "Sigstore verify",
    category: Category::Provenance,
    tier: Tier::Fast,
    description: "Sigstore provenance verification runs but rejections only log — they do NOT block \
         the install or refuse the approval. Degraded posture: a forged bundle would \
         surface as a warning line, not a refused install.",
    when_fires: "Resolved enforce-mode is `warn` (set via `LPM_PROVENANCE_ENFORCE=warn` or \
         `[sigstore] verify = \"warn\"`). A forged bundle would surface as a log line but \
         the install would still proceed.",
    remediation: "Make verifier rejections block the operation: unset `LPM_PROVENANCE_ENFORCE` (or set it to `deny`), or \
         run `lpm config sigstore --set deny`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SIGSTORE_VERIFY_DISABLED: CheckEntry = CheckEntry {
    code: "sigstore_verify_disabled",
    name: "Sigstore verify",
    category: Category::Provenance,
    tier: Tier::Fast,
    description: "Sigstore provenance verification is disabled fleet-wide — every attestation will \
         be IGNORED. Drift detection still runs against unverified identity data, but a \
         malicious or compromised registry can lie about who built a package and the \
         install will accept it.",
    when_fires: "Resolved enforce-mode is `off` (set via `LPM_PROVENANCE_ENFORCE=off` or \
         `[sigstore] verify = \"off\"`). LPM CLI does not recommend disabled verification \
         as a persistent setting.",
    remediation: "Re-enable verification: unset `LPM_PROVENANCE_ENFORCE` (or set it to `deny`), \
         or run `lpm config sigstore --set deny`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

// `POLICY_SCOPE_PROJECT_ONLY` was removed — `lpm install -g`
// now honors the same script-policy / sandbox / cooldown / drift gates
// as project installs, so the boundary it described no longer exists.

pub static POLICY_FORCE_SECURITY_FLOOR: CheckEntry = CheckEntry {
    code: "policy_force_security_floor",
    name: "Script policy",
    category: Category::Sandbox,
    tier: Tier::Extended,
    description: "The force-security-floor setting suspends approvals and keeps the security floor active.",
    when_fires: "The global force-security-floor configuration is true.",
    remediation: "Review why the security floor was forced before running `lpm security unlock floor-edit --global`, then `lpm config unset force-security-floor`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static MANAGED_POLICY_UNKNOWN_KEY: CheckEntry = CheckEntry {
    code: "managed_policy_unknown_key",
    name: "Managed security policy",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "The managed security policy contains an unrecognized key or section that LPM ignores.",
    when_fires: "A managed security policy file contains an unknown top-level key or section key.",
    remediation: "Fix the misspelled key or remove the unsupported setting from the managed security policy file, then verify with `lpm security status`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

// ──────────────────────────────────────────────────────────────────
// Manifest compat (workspace-owned; thin adapter)
// ──────────────────────────────────────────────────────────────────
//
// These statics carry typed `CheckEntry` references so the runtime
// emission site can call `Check::warn(&PNPM_OVERRIDES_DRIFT, detail)`
// — but their prose fields point at the workspace's `pub const`s, so
// the underlying description / when-fires / remediation strings are
// owned by `lpm-workspace`. No duplication; updates to the workspace
// const flow through automatically.

pub static UNSUPPORTED_OVERRIDE_VALUES: CheckEntry = CheckEntry {
    code: lpm_workspace::UNSUPPORTED_OVERRIDE_VALUES_META.code,
    name: lpm_workspace::UNSUPPORTED_OVERRIDE_VALUES_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::UNSUPPORTED_OVERRIDE_VALUES_META.description,
    when_fires: lpm_workspace::UNSUPPORTED_OVERRIDE_VALUES_META.when_fires,
    remediation: lpm_workspace::UNSUPPORTED_OVERRIDE_VALUES_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static PNPM_PATCHES_DRIFT: CheckEntry = CheckEntry {
    code: lpm_workspace::PNPM_PATCHES_DRIFT_META.code,
    name: lpm_workspace::PNPM_PATCHES_DRIFT_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::PNPM_PATCHES_DRIFT_META.description,
    when_fires: lpm_workspace::PNPM_PATCHES_DRIFT_META.when_fires,
    remediation: lpm_workspace::PNPM_PATCHES_DRIFT_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static PNPM_PEER_RULES_DRIFT: CheckEntry = CheckEntry {
    code: lpm_workspace::PNPM_PEER_RULES_DRIFT_META.code,
    name: lpm_workspace::PNPM_PEER_RULES_DRIFT_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::PNPM_PEER_RULES_DRIFT_META.description,
    when_fires: lpm_workspace::PNPM_PEER_RULES_DRIFT_META.when_fires,
    remediation: lpm_workspace::PNPM_PEER_RULES_DRIFT_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static PNPM_AUDIT_CONFIG_DRIFT: CheckEntry = CheckEntry {
    code: lpm_workspace::PNPM_AUDIT_CONFIG_DRIFT_META.code,
    name: lpm_workspace::PNPM_AUDIT_CONFIG_DRIFT_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::PNPM_AUDIT_CONFIG_DRIFT_META.description,
    when_fires: lpm_workspace::PNPM_AUDIT_CONFIG_DRIFT_META.when_fires,
    remediation: lpm_workspace::PNPM_AUDIT_CONFIG_DRIFT_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static ENGINES_NPM_IGNORED: CheckEntry = CheckEntry {
    code: lpm_workspace::ENGINES_NPM_IGNORED_META.code,
    name: lpm_workspace::ENGINES_NPM_IGNORED_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::ENGINES_NPM_IGNORED_META.description,
    when_fires: lpm_workspace::ENGINES_NPM_IGNORED_META.when_fires,
    remediation: lpm_workspace::ENGINES_NPM_IGNORED_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static ENGINES_PNPM_IGNORED: CheckEntry = CheckEntry {
    code: lpm_workspace::ENGINES_PNPM_IGNORED_META.code,
    name: lpm_workspace::ENGINES_PNPM_IGNORED_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::ENGINES_PNPM_IGNORED_META.description,
    when_fires: lpm_workspace::ENGINES_PNPM_IGNORED_META.when_fires,
    remediation: lpm_workspace::ENGINES_PNPM_IGNORED_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static ENGINES_YARN_IGNORED: CheckEntry = CheckEntry {
    code: lpm_workspace::ENGINES_YARN_IGNORED_META.code,
    name: lpm_workspace::ENGINES_YARN_IGNORED_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::ENGINES_YARN_IGNORED_META.description,
    when_fires: lpm_workspace::ENGINES_YARN_IGNORED_META.when_fires,
    remediation: lpm_workspace::ENGINES_YARN_IGNORED_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static ENGINES_BUN_IGNORED: CheckEntry = CheckEntry {
    code: lpm_workspace::ENGINES_BUN_IGNORED_META.code,
    name: lpm_workspace::ENGINES_BUN_IGNORED_META.name,
    category: Category::ManifestCompat,
    tier: Tier::Extended,
    description: lpm_workspace::ENGINES_BUN_IGNORED_META.description,
    when_fires: lpm_workspace::ENGINES_BUN_IGNORED_META.when_fires,
    remediation: lpm_workspace::ENGINES_BUN_IGNORED_META.remediation,
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_DISPATCHER_HEALTHY: CheckEntry = CheckEntry {
    code: "cron_dispatcher_healthy",
    name: "Cron dispatcher",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The per-user OS cron dispatcher is installed, points to the current lpm binary, and ticks on schedule.",
    when_fires: "Emitted when enabled cron jobs exist and the OS dispatcher passes binary and heartbeat checks.",
    remediation: "No action required.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static CRON_ENTRY_MISSING: CheckEntry = CheckEntry {
    code: "cron_entry_missing",
    name: "Cron dispatcher missing",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "Enabled cron jobs are registered in ~/.lpm/cron, but the per-user OS scheduler entry is missing.",
    when_fires: "Emitted when enabled cron jobs exist but the launchd plist, systemd timer, crontab block, or Windows Task Scheduler entry is absent.",
    remediation: "Run `lpm cron repair` to reinstall the OS cron dispatcher.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static CRON_ENTRY_STALE_BINARY: CheckEntry = CheckEntry {
    code: "cron_entry_stale_binary",
    name: "Cron dispatcher binary path",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The OS cron dispatcher points to a missing or outdated lpm executable path.",
    when_fires: "Emitted when the registered executable no longer exists or differs from the active lpm binary.",
    remediation: "Run `lpm cron repair` to update the dispatcher executable path.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_STALLED: CheckEntry = CheckEntry {
    code: "cron_stalled",
    name: "Cron dispatcher heartbeat",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The OS cron dispatcher has not recorded a tick heartbeat within two expected wake intervals (dispatcher may be stalled or the machine was asleep).",
    when_fires: "Emitted when enabled cron jobs exist and `schedule.idx` shows no tick for more than twice the maximum wake-hint gap.",
    remediation: "Wait for the next wake after sleep, or run `lpm cron repair` and verify the OS scheduler is enabled.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_LINGER_DISABLED: CheckEntry = CheckEntry {
    code: "cron_linger_disabled",
    name: "Linux systemd linger",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "Linux systemd user lingering is disabled, so user cron timers pause when you log out.",
    when_fires: "Emitted on Linux when systemd --user is active, cron jobs are enabled, and `loginctl show-user` reports `Linger=no`.",
    remediation: "Run `loginctl enable-linger $USER` if you want scheduled jobs to run while logged out.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_PROJECT_MISSING: CheckEntry = CheckEntry {
    code: "cron_project_missing",
    name: "Cron project directories",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "One or more registered cron jobs target a project directory that is missing or replaced.",
    when_fires: "Emitted when a project-scoped cron job's directory does not exist or changed directory identity.",
    remediation: "Run `lpm cron update <name> --cwd <new-path>` or `lpm cron remove <name>`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_JOB_FAILING: CheckEntry = CheckEntry {
    code: "cron_job_failing",
    name: "Cron job status",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "One or more enabled cron jobs failed on their most recent execution.",
    when_fires: "Emitted when an enabled cron job's latest run recorded a failure, timeout, or unresolved environment.",
    remediation: "Inspect output with `lpm cron logs <name>` and test via `lpm cron run <name>`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static CRON_REGISTRY_CORRUPT: CheckEntry = CheckEntry {
    code: "cron_registry_corrupt",
    name: "Cron registry file",
    category: Category::Infrastructure,
    tier: Tier::Extended,
    description: "The cron job registry file (`~/.lpm/cron/jobs.json`) could not be parsed or read.",
    when_fires: "Emitted when `jobs.json` contains invalid JSON, an unsupported schema version, or is unreadable.",
    remediation: "Inspect or repair `~/.lpm/cron/jobs.json`, then run `lpm cron repair`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

/// Manifest-compat catalog entries in stable order (mirrors
/// `lpm_workspace::MANIFEST_COMPAT_CATALOG`). Used by the runtime
/// adapter in `commands::doctor` to look up the typed entry by code.
pub static MANIFEST_COMPAT_ENTRIES: &[&CheckEntry] = &[
    &UNSUPPORTED_OVERRIDE_VALUES,
    &PNPM_PATCHES_DRIFT,
    &PNPM_PEER_RULES_DRIFT,
    &PNPM_AUDIT_CONFIG_DRIFT,
    &ENGINES_NPM_IGNORED,
    &ENGINES_PNPM_IGNORED,
    &ENGINES_YARN_IGNORED,
    &ENGINES_BUN_IGNORED,
];

/// Look up the typed catalog entry for a manifest-compat code.
/// Used by the runtime emission path in `commands::doctor` so the
/// [`crate::commands::doctor::Check`] constructor can take a
/// `&'static CheckEntry` for codes whose runtime row comes from a
/// workspace-side detector.
pub fn manifest_compat_entry(code: &str) -> Option<&'static CheckEntry> {
    MANIFEST_COMPAT_ENTRIES
        .iter()
        .copied()
        .find(|entry| entry.code == code)
}

// ──────────────────────────────────────────────────────────────────
// Catalog enumeration
// ──────────────────────────────────────────────────────────────────

/// Every CLI-side `CheckEntry`, in display order. Manifest-compat
/// entries are pulled in separately at runtime via the adapter in
/// [`all_entries`] so each catalog stays editable from one file.
pub static CLI_CATALOG: &[&CheckEntry] = &[
    // Infrastructure
    &REGISTRY_REACHABLE,
    &REGISTRY_UNREACHABLE,
    &GLOBAL_STORE_ACCESSIBLE,
    &GLOBAL_STORE_INACCESSIBLE,
    // Auth
    &AUTH_VALID,
    &AUTH_INVALID,
    &AUTH_MISSING,
    &AUTH_UNVERIFIED,
    &AUTH_STORAGE_KEYCHAIN,
    &AUTH_STORAGE_FALLBACK,
    &VAULT_STORAGE_KEYCHAIN,
    &VAULT_STORAGE_NATIVE,
    &VAULT_STORAGE_NATIVE_WITH_FALLBACK,
    &VAULT_STORAGE_FALLBACK,
    &VAULT_STORAGE_UNAVAILABLE,
    &LPM_HOME_DEFAULT_STATE_UNUSED,
    // Policy extensions
    &POLICY_EXTENSIONS_NOT_CONFIGURED,
    &POLICY_EXTENSIONS_CONFIGURED,
    &POLICY_EXTENSION_REPORT_MODE,
    &POLICY_EXTENSION_COMMAND_UNAVAILABLE,
    &POLICY_EXTENSION_CONFIG_INVALID,
    // Project state
    &PACKAGE_JSON_PRESENT,
    &PACKAGE_JSON_MISSING,
    &PACKAGE_JSON_INVALID,
    &LPM_TOML_INVALID,
    &LINKER_CONFIG_INVALID,
    &LINKER_MODE_RESOLVED,
    &NODE_CONFIG_INVALID,
    &NODE_MODULES_ISOLATED_HEALTHY,
    &NODE_MODULES_HOISTED_HEALTHY,
    &NODE_MODULES_VIRTUAL_HEALTHY,
    &NODE_MODULES_INCOMPLETE,
    &NODE_MODULES_SYMLINKED,
    &NODE_MODULES_MIXED_LAYOUT,
    &NODE_MODULES_NO_STORE,
    &NODE_MODULES_LEGACY_LAYOUT,
    &NODE_MODULES_MISSING,
    &V2_STORE_ORPHANS,
    &STORE_ORPHAN_ANALYSIS_UNAVAILABLE,
    &LOCKFILE_PRESENT,
    &LOCKFILE_MISSING,
    &LOCKFILE_CORRUPT,
    &LOCKFILE_BINARY_OBSOLETE,
    &PROJECT_STATE_UNTRACKED,
    &PROJECT_STATE_TRACKED,
    &ROOT_GITIGNORE_IGNORES_LPM,
    &ROOT_GITIGNORE_MISSING_LPM,
    &DEPLOY_OUTPUT_DEPENDENCIES_COMMITTABLE,
    &DEPLOY_OUTPUT_DEPENDENCIES_IGNORED,
    &DEPS_SYNC_CLEAN,
    &DEPS_SYNC_DRIFT,
    &WORKSPACE_MEMBER_SYMLINK_SKIPPED,
    &LOCAL_SOURCE_DIR_OK,
    &LOCAL_SOURCE_TARBALL_OK,
    &LOCAL_SOURCE_DIR_NO_PKG,
    &LOCAL_SOURCE_INVALID_TYPE,
    &LOCAL_SOURCE_LINK_TO_FILE,
    &LOCAL_SOURCE_LINK_MISSING,
    &LOCAL_SOURCE_EMPTY_PATH,
    &LOCAL_SOURCE_UNREADABLE,
    // lpm.json
    &LPM_JSON_VALID,
    &LPM_JSON_SCHEMA_WARNINGS,
    &LPM_JSON_INVALID_SYNTAX,
    &LPM_JSON_NOT_OBJECT,
    &LPM_JSON_UNREADABLE,
    // Runtime
    &NODE_ENGINE_COMPATIBLE,
    &NODE_ENGINE_MISMATCH,
    &NODE_MANAGED_MATCH,
    &NODE_PINNED_UNMET,
    &NODE_MISSING_PINNED,
    &NODE_SYSTEM_UNPINNED,
    &NODE_MISSING_UNPINNED,
    &BUN_MANAGED_MATCH,
    &BUN_PINNED_UNMET,
    &BUN_MISSING_PINNED,
    // Tunnel
    &TUNNEL_ACTIVE,
    &TUNNEL_IDLE,
    &TUNNEL_UNAUTHENTICATED,
    &TUNNEL_UNVERIFIED,
    &TUNNEL_NOT_CLAIMED,
    &TUNNEL_OWNED_BY_OTHER,
    &TUNNEL_UNREACHABLE,
    &TUNNEL_UNKNOWN_BASE,
    &TUNNEL_DOMAIN_NO_DOT,
    &TUNNEL_DOMAIN_EMPTY_LABEL,
    &TUNNEL_DOMAIN_LABEL_TOO_LONG,
    &TUNNEL_DOMAIN_TOO_LONG,
    &TUNNEL_SUBDOMAIN_LENGTH,
    &TUNNEL_SUBDOMAIN_CHARS,
    &TUNNEL_SUBDOMAIN_HYPHEN,
    // Code quality
    &LINT_CLEAN,
    &LINT_WARNINGS,
    &LINT_ERRORS,
    &LINT_UNPARSEABLE,
    &LINT_PROBE_FAILED,
    &FMT_CLEAN,
    &FMT_UNFORMATTED,
    &FMT_OTHER_ISSUE,
    &FMT_PROBE_FAILED,
    // TypeScript
    &TYPESCRIPT_HEALTHY,
    &TYPESCRIPT_MISSING_FOR_TSCONFIG,
    &TYPESCRIPT_UNAVAILABLE,
    // Plugin
    &PLUGIN_PIN_UNAVAILABLE,
    &PLUGIN_UP_TO_DATE,
    &PLUGIN_UPDATE_AVAILABLE,
    &PLUGIN_UPDATE_CHECK_FAILED,
    // Workspace
    &WORKSPACE_ACYCLIC,
    &WORKSPACE_CYCLE,
    &WORKSPACE_DISCOVERY_FAILED,
    // Globals
    &GLOBAL_MANIFEST_VALID,
    &GLOBAL_MANIFEST_ABSENT,
    &GLOBAL_MANIFEST_CORRUPT,
    &GLOBAL_MANIFEST_STRUCTURALLY_INVALID,
    &GLOBAL_BIN_ON_PATH,
    &GLOBAL_BIN_OFF_PATH,
    &GLOBAL_SHIMS_CLEAN,
    &GLOBAL_SHIMS_NO_DIR,
    &GLOBAL_SHIMS_ORPHANS,
    &GLOBAL_SHIMS_UNREADABLE,
    &GLOBAL_SHIM_TARGETS_HEALTHY,
    &GLOBAL_SHIM_TARGETS_STALE,
    &GLOBAL_INSTALL_ROOTS_EMPTY,
    &GLOBAL_INSTALL_ROOTS_HEALTHY,
    &GLOBAL_INSTALL_ROOTS_UNHEALTHY,
    &GLOBAL_TRUSTED_DEPS_VALID,
    &GLOBAL_TRUSTED_DEPS_ABSENT,
    &GLOBAL_TRUSTED_DEPS_CORRUPT,
    // Sandbox + script policy
    &SANDBOX_AVAILABLE,
    &SANDBOX_SETUP_REQUIRED,
    &SANDBOX_HELPER_MISSING,
    &SANDBOX_DEGRADED,
    &SANDBOX_DISABLED_BY_USER,
    &SANDBOX_CONFIG_APPROVAL_REQUIRED,
    &SANDBOX_KERNEL_TOO_OLD,
    &SANDBOX_LANDLOCK_UNAVAILABLE,
    &SANDBOX_UNSUPPORTED_PLATFORM,
    &SANDBOX_LPM_HOME_REACHABLE,
    &SANDBOX_PROBE_FAILED,
    &POLICY_FORCE_SECURITY_FLOOR,
    &MANAGED_POLICY_UNKNOWN_KEY,
    // Sigstore provenance posture
    &SIGSTORE_CONFIG_APPROVAL_REQUIRED,
    &SIGSTORE_VERIFY_ENFORCED,
    &SIGSTORE_VERIFY_WARN_MODE,
    &SIGSTORE_VERIFY_DISABLED,
    &NAMED_QUERY_CHECKS_PASS,
    &NAMED_QUERY_CHECKS_FAILED,
    // Cron scheduler
    &CRON_DISPATCHER_HEALTHY,
    &CRON_ENTRY_MISSING,
    &CRON_ENTRY_STALE_BINARY,
    &CRON_STALLED,
    &CRON_LINGER_DISABLED,
    &CRON_PROJECT_MISSING,
    &CRON_JOB_FAILING,
    &CRON_REGISTRY_CORRUPT,
    &AUDIT_IGNORE_CONFIG_INVALID,
    &AUDIT_IGNORE_EXPIRED,
    &AUDIT_IGNORE_MISSING_METADATA,
    &AUDIT_IGNORE_PACKAGE_UNMATCHED,
];

/// One row in the unified inventory surface used by `lpm doctor list`.
/// Workspace-owned codes (manifest-compat) get adapted into this
/// shape from [`lpm_workspace::ManifestCompatCatalogEntry`] without
/// duplicating their prose — the workspace crate stays the source
/// of truth for that subset.
#[derive(Debug, Clone)]
pub struct InventoryRow {
    pub code: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub tier: Tier,
    pub description: &'static str,
    pub when_fires: &'static str,
    pub remediation: &'static str,
    pub possible_severities: Vec<&'static str>,
    pub auto_fix: Option<&'static str>,
}

impl InventoryRow {
    fn from_cli(entry: &'static CheckEntry) -> Self {
        // Convert each typed-Severity variant to its stable `as_str()`.
        // ~96 catalog entries with 1–2 severities each — negligible work
        // on a non-hot path. Owned `Vec` keeps the row self-contained
        // (no static pools, no leak path, multi-severity Just Works
        // when the catalog grows to support it).
        let possible_severities = entry
            .possible_severities
            .iter()
            .map(|s| s.as_str())
            .collect();
        Self {
            code: entry.code,
            name: entry.name,
            category: entry.category,
            tier: entry.tier,
            description: entry.description,
            when_fires: entry.when_fires,
            remediation: entry.remediation,
            possible_severities,
            auto_fix: entry.auto_fix.map(DoctorFix::label),
        }
    }
}

/// Unified inventory: every CLI-side entry plus every manifest-compat
/// entry, in stable order. The manifest-compat rows come from typed
/// `&'static CheckEntry` wrappers whose prose fields point at the
/// workspace-owned `pub const` originals — single source of truth.
pub fn all_entries() -> Vec<InventoryRow> {
    let mut rows: Vec<InventoryRow> = CLI_CATALOG
        .iter()
        .copied()
        .chain(MANIFEST_COMPAT_ENTRIES.iter().copied())
        .map(InventoryRow::from_cli)
        .collect();
    rows.shrink_to_fit();
    rows
}

pub static LPM_TOML_INVALID: CheckEntry = CheckEntry {
    code: "lpm_toml_invalid",
    name: "lpm.toml",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "The project `lpm.toml` file has invalid syntax or an unsupported key.",
    when_fires: "A project `lpm.toml` file fails strict TOML or schema validation.",
    remediation: "Fix the reported syntax or configuration error in `lpm.toml`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static LINKER_CONFIG_INVALID: CheckEntry = CheckEntry {
    code: "linker_config_invalid",
    name: "Linker mode",
    category: Category::ProjectState,
    tier: Tier::Fast,
    description: "A linker configuration value is invalid.",
    when_fires: "A linker setting from the environment, global configuration, or package manifest is invalid.",
    remediation: "Repair the configuration source named in the detail.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static NODE_CONFIG_INVALID: CheckEntry = CheckEntry {
    code: "node_config_invalid",
    name: "Node.js",
    category: Category::Runtime,
    tier: Tier::Fast,
    description: "The configured Node.js pin cannot be read.",
    when_fires: "A Node.js pin file is unreadable, oversized, not a file, or invalid UTF-8.",
    remediation: "Repair the pin file, then rerun lpm doctor.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static PLUGIN_PIN_UNAVAILABLE: CheckEntry = CheckEntry {
    code: "plugin_pin_unavailable",
    name: "Plugin",
    category: Category::Plugin,
    tier: Tier::Extended,
    description: "A pinned tool is not available for local diagnostics.",
    when_fires: "The tool pin is invalid, uninstalled, or lacks a valid verification receipt.",
    remediation: "Repair the tools configuration or run the tool command to install the pinned version.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static SIGSTORE_CONFIG_APPROVAL_REQUIRED: CheckEntry = CheckEntry {
    code: "sigstore_config_approval_required",
    name: "Sigstore verify",
    category: Category::Provenance,
    tier: Tier::Fast,
    description: "The requested Sigstore mode cannot be authorized.",
    when_fires: "The override needs a project unlock, violates managed policy, or approval state cannot be read.",
    remediation: "Restore the approved mode or follow the approval guidance in the detail.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static NAMED_QUERY_CHECKS_PASS: CheckEntry = CheckEntry {
    code: "named_query_checks_pass",
    name: "Named queries",
    category: Category::Policy,
    tier: Tier::Extended,
    description: "All configured `package.json > lpm > queries` checks passed.",
    when_fires: "The project defines `lpm.queries` in `package.json` and every evaluated check satisfied its expectation.",
    remediation: "No action needed.",
    possible_severities: &[Severity::Pass],
    auto_fix: None,
};

pub static NAMED_QUERY_CHECKS_FAILED: CheckEntry = CheckEntry {
    code: "named_query_checks_failed",
    name: "Named queries",
    category: Category::Policy,
    tier: Tier::Extended,
    description: "One or more `package.json > lpm > queries` checks failed or could not be evaluated.",
    when_fires: "A configured named query exceeded its expectation, had undecided packages, or failed validation.",
    remediation: "Run `lpm query --check` to inspect failing named checks and fix the offending dependencies or rules.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static AUDIT_IGNORE_CONFIG_INVALID: CheckEntry = CheckEntry {
    code: "audit_ignore_config_invalid",
    name: "Audit ignore configuration",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "`package.json > lpm > audit` contains invalid fields, advisory IDs, expiry timestamps, or package selectors.",
    when_fires: "The project declares `lpm.audit` in `package.json` and strict schema validation rejects one or more entries.",
    remediation: "Fix the reported `lpm.audit` entry in `package.json` and re-run `lpm doctor` or `lpm audit`.",
    possible_severities: &[Severity::Fail],
    auto_fix: None,
};

pub static AUDIT_IGNORE_EXPIRED: CheckEntry = CheckEntry {
    code: "audit_ignore_expired",
    name: "Expired audit ignores",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "One or more `package.json > lpm > audit.ignore` rules have passed their `expires` timestamp.",
    when_fires: "An ignore rule in `lpm.audit.ignore` has an `expires` value in the past; expired rules no longer suppress vulnerabilities.",
    remediation: "Upgrade the affected dependency and remove the expired rule, or review and extend its expiry with a documented reason.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static AUDIT_IGNORE_MISSING_METADATA: CheckEntry = CheckEntry {
    code: "audit_ignore_missing_metadata",
    name: "Audit ignore metadata",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "One or more `package.json > lpm > audit.ignore` entries omit `reason` or `expires`.",
    when_fires: "An ignore entry uses bare shorthand (`\"GHSA-...\"`) or an object missing `reason` or `expires`.",
    remediation: "Document why the advisory is ignored and when to re-evaluate by using `{ \"id\", \"reason\", \"expires\" }`.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

pub static AUDIT_IGNORE_PACKAGE_UNMATCHED: CheckEntry = CheckEntry {
    code: "audit_ignore_package_unmatched",
    name: "Unmatched audit ignore package scope",
    category: Category::Policy,
    tier: Tier::Fast,
    description: "One or more `packages` selectors in `lpm.audit.ignore` do not match any locked package in `lpm.lock`.",
    when_fires: "A package or exact version listed in `lpm.audit.ignore[].packages` is absent from the current `lpm.lock`.",
    remediation: "Remove stale ignore entries whose target package or version is no longer installed.",
    possible_severities: &[Severity::Warn],
    auto_fix: None,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Catalog completeness drift-guard. Closes the second-hop gap
    /// the constructor signature alone cannot enforce.
    ///
    /// `Check::pass / fail / warn` already require `&'static CheckEntry`
    /// at the call site, so an emitted code is, by construction, a
    /// registered static. But [`CLI_CATALOG`] and [`MANIFEST_COMPAT_ENTRIES`]
    /// are still hand-maintained slices — a `pub static FOO: CheckEntry`
    /// can be defined and used at a call site without being added to
    /// those lists, in which case `lpm doctor list` would silently miss
    /// it AND the JSON inventory would be incomplete.
    ///
    /// This test parses this module's own source via `include_str!`,
    /// extracts every `pub static <NAME>: CheckEntry` declaration, and
    /// asserts each `<NAME>` appears as `&NAME,` in the source — the
    /// substring used by both registration slices. Define-but-don't-
    /// register fails the test with a pointer to the offending name.
    #[test]
    fn every_pub_static_check_entry_is_registered_for_listing() {
        const SRC: &str = include_str!("doctor_catalog.rs");

        // Walk the file and pull every `pub static <NAME>: CheckEntry`
        // declaration. rustfmt keeps the declaration on a single line
        // (the `=` opens a struct literal across many lines), so a
        // line-based scan is robust.
        let mut declared: Vec<&str> = Vec::new();
        for line in SRC.lines() {
            let trim = line.trim_start();
            if let Some(rest) = trim.strip_prefix("pub static ")
                && let Some(idx) = rest.find(": CheckEntry =")
            {
                declared.push(&rest[..idx]);
            }
        }

        assert!(
            !declared.is_empty(),
            "scanner found no `pub static` CheckEntry declarations — \
             the source layout changed; update this test rather than \
             skipping it"
        );

        // Each declared name must appear in the source as `&NAME,`,
        // which is the literal form used inside both registration
        // slices. The trailing comma anchors the match so a
        // substring-prefix collision (`&FOO_BAR` vs `&FOO`) cannot
        // false-pass.
        let mut unregistered: Vec<&str> = Vec::new();
        for name in &declared {
            let needle = format!("&{name},");
            if !SRC.contains(&needle) {
                unregistered.push(name);
            }
        }

        assert!(
            unregistered.is_empty(),
            "catalog static(s) defined but not registered in CLI_CATALOG \
             or MANIFEST_COMPAT_ENTRIES — `lpm doctor list` would miss \
             them. Add `&{first},` (and the rest) to the appropriate \
             slice in `doctor_catalog.rs`. Unregistered: {unregistered:?}",
            first = unregistered[0]
        );

        // Sanity floor: the catalog has many entries; if this number
        // ever drops sharply, something else is wrong.
        assert!(
            declared.len() >= 50,
            "expected at least 50 `pub static CheckEntry` declarations; \
             found {}. Has the catalog been gutted?",
            declared.len()
        );
    }

    #[test]
    fn every_catalog_entry_has_unique_code() {
        let mut codes: Vec<&str> = CLI_CATALOG.iter().map(|e| e.code).collect();
        let len = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), len, "duplicate code(s) in CLI_CATALOG");
    }

    #[test]
    fn every_catalog_entry_declares_at_least_one_severity() {
        for entry in CLI_CATALOG {
            assert!(
                !entry.possible_severities.is_empty(),
                "entry `{}` declares no severities",
                entry.code
            );
        }
    }

    #[test]
    fn every_catalog_entry_has_non_empty_metadata() {
        for entry in CLI_CATALOG {
            assert!(!entry.code.is_empty(), "entry has empty code");
            assert!(
                !entry.name.is_empty(),
                "entry `{}` has empty name",
                entry.code
            );
            assert!(
                !entry.description.is_empty(),
                "entry `{}` has empty description",
                entry.code
            );
            assert!(
                !entry.when_fires.is_empty(),
                "entry `{}` has empty when_fires",
                entry.code
            );
            assert!(
                !entry.remediation.is_empty(),
                "entry `{}` has empty remediation",
                entry.code
            );
        }
    }

    /// Tier drift-guard. Every `pub static <NAME>: CheckEntry`
    /// declaration in this module MUST explicitly assign a `tier:`
    /// field — leaving it to a struct-literal default is impossible
    /// (the field has no default), but a copy-paste of an old entry
    /// shape that pre-dates the tier field would fail to compile at
    /// the field-init level. This test is the belt-and-braces:
    /// every declaration has a `tier:` line between the opening `{`
    /// and the closing `};`. Catches the case where someone reorders
    /// fields or splits a declaration across helpers in a way that
    /// confuses the compiler about which entry the tier belongs to.
    ///
    /// Also asserts the fast-tier population stays bounded — sharp
    /// changes here are worth a second look, since the fast preset
    /// is the user-visible default surface of `lpm doctor`.
    #[test]
    fn every_pub_static_check_entry_declares_a_tier() {
        const SRC: &str = include_str!("doctor_catalog.rs");

        let mut current_entry: Option<&str> = None;
        let mut tier_seen_in_current = false;
        let mut missing: Vec<&str> = Vec::new();

        for line in SRC.lines() {
            let trim = line.trim_start();
            if let Some(rest) = trim.strip_prefix("pub static ")
                && let Some(idx) = rest.find(": CheckEntry =")
            {
                // Close out the previous entry before opening the new one.
                if let Some(name) = current_entry
                    && !tier_seen_in_current
                {
                    missing.push(name);
                }
                current_entry = Some(&rest[..idx]);
                tier_seen_in_current = false;
                continue;
            }
            if current_entry.is_some() && trim.starts_with("tier:") {
                tier_seen_in_current = true;
            }
            if current_entry.is_some() && trim == "};" {
                if !tier_seen_in_current && let Some(name) = current_entry {
                    missing.push(name);
                }
                current_entry = None;
                tier_seen_in_current = false;
            }
        }
        // Trailing entry, in case the file ends without a closing `};`
        // line (shouldn't happen, but guard against scanner drift).
        if let Some(name) = current_entry
            && !tier_seen_in_current
        {
            missing.push(name);
        }

        assert!(
            missing.is_empty(),
            "catalog static(s) missing a `tier:` field — every \
             `pub static <NAME>: CheckEntry = CheckEntry {{ ... }}` \
             MUST assign a tier explicitly. Missing: {missing:?}"
        );

        // Population sanity floors: at least one entry in each tier.
        // Catches the case where someone bulk-edits to a single tier.
        let fast = CLI_CATALOG
            .iter()
            .chain(MANIFEST_COMPAT_ENTRIES.iter())
            .filter(|e| matches!(e.tier, Tier::Fast))
            .count();
        let extended = CLI_CATALOG
            .iter()
            .chain(MANIFEST_COMPAT_ENTRIES.iter())
            .filter(|e| matches!(e.tier, Tier::Extended))
            .count();
        assert!(
            fast > 0 && extended > 0,
            "both tiers must have at least one entry; got fast={fast} extended={extended}"
        );
    }

    #[test]
    fn all_entries_includes_manifest_compat_codes() {
        let rows = all_entries();
        let codes: HashSet<&str> = rows.iter().map(|r| r.code).collect();
        for entry in lpm_workspace::MANIFEST_COMPAT_CATALOG {
            assert!(
                codes.contains(entry.code),
                "all_entries() missing manifest-compat code `{}`",
                entry.code
            );
        }
    }

    #[test]
    fn all_entries_is_unique_across_cli_and_manifest_compat() {
        let rows = all_entries();
        let mut codes: Vec<&str> = rows.iter().map(|r| r.code).collect();
        let len = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(
            codes.len(),
            len,
            "duplicate code(s) across CLI_CATALOG and MANIFEST_COMPAT_CATALOG"
        );
    }

    /// Cross-crate parity drift-guard.
    ///
    /// `lpm_workspace::MANIFEST_COMPAT_CATALOG` is the source of truth
    /// for manifest-compat code prose; `lpm_cli` declares a typed
    /// `&'static CheckEntry` wrapper per code in
    /// [`MANIFEST_COMPAT_ENTRIES`]. Both lists are hand-maintained.
    /// Adding a code to the workspace catalog without adding the CLI
    /// wrapper would compile fine, pass the workspace-side guard, AND
    /// pass the CLI-side `every_pub_static_check_entry_is_registered_for_listing`
    /// guard — but the runtime adapter at
    /// [`crate::commands::doctor::check_manifest_compat`] would
    /// silently drop the issue (no matching `&'static CheckEntry`
    /// resolves), and `lpm doctor list` would not list the new code.
    ///
    /// This test asserts every workspace-declared code resolves to a
    /// CLI-side wrapper via [`manifest_compat_entry`]. Adding a code
    /// to one list without the other fails this test before merge.
    #[test]
    fn manifest_compat_entries_cover_workspace_catalog() {
        for entry in lpm_workspace::MANIFEST_COMPAT_CATALOG {
            let resolved = manifest_compat_entry(entry.code);
            assert!(
                resolved.is_some(),
                "lpm_workspace::MANIFEST_COMPAT_CATALOG declares code `{}` but \
                 lpm_cli::doctor_catalog::MANIFEST_COMPAT_ENTRIES has no matching \
                 `pub static CheckEntry` wrapper. Add a wrapper that references \
                 `lpm_workspace::{}_META` (or the equivalent const) and register \
                 it into `MANIFEST_COMPAT_ENTRIES`.",
                entry.code,
                entry.code.to_uppercase(),
            );
        }

        // Symmetric check: no CLI wrapper exists for a code the
        // workspace doesn't declare. Catches stale wrappers left behind
        // when a workspace code gets removed.
        let workspace_codes: HashSet<&str> = lpm_workspace::MANIFEST_COMPAT_CATALOG
            .iter()
            .map(|e| e.code)
            .collect();
        for entry in MANIFEST_COMPAT_ENTRIES {
            assert!(
                workspace_codes.contains(entry.code),
                "lpm_cli::doctor_catalog::MANIFEST_COMPAT_ENTRIES carries `{}` but \
                 the workspace catalog no longer declares it. Remove the stale \
                 wrapper from `MANIFEST_COMPAT_ENTRIES`.",
                entry.code,
            );
        }
    }

    #[test]
    fn permits_returns_true_for_declared_severity() {
        assert!(REGISTRY_REACHABLE.permits(Severity::Pass));
        assert!(REGISTRY_UNREACHABLE.permits(Severity::Fail));
        assert!(NODE_MODULES_LEGACY_LAYOUT.permits(Severity::Warn));
    }

    #[test]
    fn permits_returns_false_for_undeclared_severity() {
        assert!(!REGISTRY_REACHABLE.permits(Severity::Fail));
        assert!(!REGISTRY_UNREACHABLE.permits(Severity::Pass));
        assert!(!NODE_MODULES_LEGACY_LAYOUT.permits(Severity::Fail));
    }
}
