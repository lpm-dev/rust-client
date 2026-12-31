//! `engines.lpm` and `engines.node` enforcement, plus the manifest-side
//! compatibility warning loop.
//!
//! Reads `engines` from the workspace root and installed dependency
//! metadata, compares constraints against the running stable compatibility
//! version (`engines.lpm`) and the effective Node version (`engines.node`),
//! and aborts the install / rebuild / add pipeline when a required constraint
//! isn't satisfied. While we have the parsed root manifest in hand, this is
//! also the right place to emit the structured manifest-compat warnings driven
//! by [`lpm_workspace::PackageJson::manifest_compat_issues`] — a single
//! emission shared across install / rebuild / add.
//!
//! ## Defaults
//!
//! - Root `engines.lpm` and `engines.node` stay strict by default (mismatches abort).
//! - Installed optional dependency `engines.node` mismatches are skipped by default
//!   (unless engine enforcement is explicitly disabled).
//! - Installed required dependency `engines.node` warns by default and aborts when
//!   `engine-strict = true` is explicitly configured via `package.json > lpm.engineStrict`,
//!   project `.npmrc`, `~/.lpm/config.toml`, or user `~/.npmrc`.
//! - Unknown `engines.<other-pm>` keys (`npm`, `pnpm`, `yarn`, `bun`),
//!   `pnpm.overrides` / `pnpm.patchedDependencies` drift, and other
//!   manifest-side silent drops produce one-line stderr warnings via
//!   the shared detector.
//! - When **no `package.json` exists** (workspace root or otherwise),
//!   the gate skips silently. This preserves `lpm add`'s plain-source-
//!   copy flow into directories without a manifest.
//!
//! Opt-out (highest precedence first):
//! - `--no-engine-strict` CLI flag
//! - `package.json > lpm > engineStrict: false`
//! - project `<root>/.npmrc` `engine-strict=false`
//! - `~/.lpm/config.toml > engine-strict = false`
//! - user `~/.npmrc` `engine-strict=false`
//!
//! Precedence is owned by [`crate::engine_strict_config`].

use crate::engine_strict_config::{self, EngineStrictSource, ResolvedEngineStrict};
use crate::output;
use lpm_common::LpmError;
use lpm_runtime::effective::{
    ObservedNodeVersion, PathNodeResolution, PathNodeVersionCache, RecordedNodeVersions,
    probe_node_fingerprint_on_path,
};
use lpm_workspace::{PackageJson, read_package_json};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

tokio::task_local! {
    static SHARED_NODE_VERSIONS: Arc<PathNodeVersionCache>;
}

pub fn capture_shared_node_versions() -> Option<Arc<PathNodeVersionCache>> {
    SHARED_NODE_VERSIONS.try_with(Arc::clone).ok()
}

pub async fn scope_shared_node_versions<F>(
    versions: Arc<PathNodeVersionCache>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    SHARED_NODE_VERSIONS.scope(versions, future).await
}

const DEFAULT_NODE_SELECTOR_HINT: &str = "22";
const NEUTRAL_NODE_SELECTOR_HINT: &str = "<matching-version>";

pub struct RootNodeEngineRequirement {
    pub required: String,
    pub engine_strict: bool,
}

pub struct NodeEngineRequirement {
    pub required: String,
    pub engine_strict: bool,
    pub source: String,
}

/// Three-state snapshot of `project_dir/package.json` for [`PreloadedProjectContext`].
/// Distinguishes a genuinely absent manifest (`Absent`) from one that exists on
/// disk but failed to read or parse (`Unprobed`), so downstream engine checks
/// still surface malformed `package.json` errors instead of silently skipping.
#[derive(Clone, Copy, Default)]
pub enum PreloadedPackage<'a> {
    #[default]
    Unprobed,
    Absent,
    Parsed(&'a PackageJson),
}

/// Pre-parsed project manifest and workspace-discovery snapshot shared across a
/// single command invocation (such as `lpm run`) to avoid repeated
/// `package.json` reads and ancestor workspace probes. Must be dropped after
/// any install and never carried across `--watch` iterations.
#[derive(Clone, Copy, Default)]
pub struct PreloadedProjectContext<'a> {
    /// Raw text of `project_dir/package.json` (`Some(None)` only when confirmed
    /// absent via NotFound; `None` if not yet probed or unreadable).
    pub package_content: Option<Option<&'a str>>,
    /// Parsed `project_dir/package.json`.
    pub package: PreloadedPackage<'a>,
    /// Enclosing workspace root and its parsed root manifest (`Some(None)` if
    /// confirmed standalone; `None` if not yet probed).
    pub workspace_root: Option<Option<(&'a Path, &'a PackageJson)>>,
    /// Project-local `lpm.json` runtime specs `(node, bun)` when `lpm.json` has
    /// already been loaded (`Some((None, None))` when checked and empty/absent).
    pub lpm_json_runtime_specs: Option<(Option<&'a str>, Option<&'a str>)>,
}

/// Earlier `node --version` results a policy may use for an unchanged Node
/// binary. It lives as long as its policy, so recording a new version does not
/// hold up the command.
#[derive(Default)]
pub struct NodeVersionReuse {
    observed: Option<ObservedNodeVersion>,
    versions: Arc<PathNodeVersionCache>,
}

impl NodeVersionReuse {
    /// Reuse the versions recorded in the LPM home and, when given, the
    /// version this project's last install observed.
    pub fn recorded(observed: Option<ObservedNodeVersion>) -> Self {
        let versions = SHARED_NODE_VERSIONS
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::new(path_node_versions()));
        Self { observed, versions }
    }

    /// Probe Node again, recording the result for later commands.
    pub fn refreshing() -> Self {
        let versions = recorded_node_versions()
            .map_or_else(PathNodeVersionCache::default, |recorded| {
                PathNodeVersionCache::with_recorded_versions(recorded.refreshing())
            });
        Self {
            observed: None,
            versions: Arc::new(versions),
        }
    }

    fn resolve(&self, cwd: &Path, path: &std::ffi::OsStr) -> PathNodeResolution {
        self.versions
            .resolve_with_observed_shared(cwd, path, self.observed.as_ref())
    }
}

/// Resolve Node for scripts, reusing and recording versions in the LPM home.
pub fn path_node_versions() -> PathNodeVersionCache {
    recorded_node_versions().map_or_else(
        PathNodeVersionCache::default,
        PathNodeVersionCache::with_recorded_versions,
    )
}

pub fn recorded_node_versions() -> Option<RecordedNodeVersions> {
    if crate::test_overrides_enabled() {
        return None;
    }
    lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| RecordedNodeVersions::at(root.cache_node_versions()))
}

#[derive(Debug)]
pub enum DependencyEngineDecision {
    Keep,
    KeepWithWarning(String),
    Skip(String),
}

/// Engine warning collected during a silent/batched dependency engine check
/// for deferred emission once a consolidated replay commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyEngineWarning {
    Mismatch(String),
    Skipped(String),
}

/// Returns `true` when `pnpm-workspace.yaml` declares unhonored
/// `patchedDependencies` that must fail the install with migration guidance.
pub fn has_unhonored_workspace_yaml_patches(root_dir: &Path, root_pkg: &PackageJson) -> bool {
    unhonored_workspace_yaml_patches(root_dir, root_pkg).is_some()
}

const MAX_DEPENDENCY_ENGINE_WARNINGS: usize = 5;

pub struct DependencyEnginePolicy {
    engine_strict: ResolvedEngineStrict,
    json_output: bool,
    script_cwd: PathBuf,
    script_path: OsString,
    node_versions: NodeVersionReuse,
    effective_node: OnceLock<PathNodeResolution>,
    emitted_dep_warnings: AtomicUsize,
    emitted_missing_node_warning: AtomicBool,
}

impl DependencyEnginePolicy {
    fn new(
        script_cwd: PathBuf,
        script_path: OsString,
        engine_strict: ResolvedEngineStrict,
        json_output: bool,
    ) -> Self {
        Self {
            engine_strict,
            json_output,
            script_cwd,
            script_path,
            node_versions: NodeVersionReuse::default(),
            effective_node: OnceLock::new(),
            emitted_dep_warnings: AtomicUsize::new(0),
            emitted_missing_node_warning: AtomicBool::new(false),
        }
    }

    /// Reuse earlier versions while the Node binary's fingerprint is unchanged.
    fn with_node_versions(mut self, node_versions: NodeVersionReuse) -> Self {
        self.node_versions = node_versions;
        self
    }

    fn with_resolved_node(
        effective_node: PathNodeResolution,
        engine_strict: ResolvedEngineStrict,
        json_output: bool,
    ) -> Self {
        Self {
            engine_strict,
            json_output,
            script_cwd: PathBuf::new(),
            script_path: OsString::new(),
            node_versions: NodeVersionReuse::default(),
            effective_node: OnceLock::from(effective_node),
            emitted_dep_warnings: AtomicUsize::new(0),
            emitted_missing_node_warning: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub fn for_test_recorded_node(bin_dir: &Path, version: &str) -> Self {
        use std::io::Write;

        let bin_name = if cfg!(windows) { "node.exe" } else { "node" };
        let node_path = bin_dir.join(bin_name);
        let mut file = std::fs::File::create(&node_path).unwrap();
        let header = if cfg!(windows) { b"MZ\0\0" } else { b"\x7fELF" };
        file.write_all(header).unwrap();
        file.set_len(16 * 1024 * 1024).unwrap();
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&node_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = bin_dir.as_os_str().to_os_string();
        let observed = ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(bin_dir, &path).unwrap(),
            version,
        );
        Self::new(
            bin_dir.to_path_buf(),
            path,
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        )
        .with_node_versions(NodeVersionReuse::recorded(Some(observed)))
    }

    fn effective_node_version(&self) -> Option<&str> {
        self.effective_node_resolution().version()
    }

    fn effective_node_resolution(&self) -> &PathNodeResolution {
        self.effective_node.get_or_init(|| {
            self.node_versions
                .resolve(&self.script_cwd, &self.script_path)
        })
    }

    fn check_node_requirement(&self, required: &str, source: String) -> Result<(), Mismatch> {
        let Some(actual) = self.effective_node_version() else {
            let selector = compatible_node_selector_hint(required);
            return Err(Mismatch {
                required: required.to_string(),
                actual: format!(
                    "not found on PATH; select one explicitly (for example, `lpm use node@{selector}`)"
                ),
                source: format!("{source} (compatibility constraint)"),
            });
        };
        let source = format!("{source} (compared against script PATH)");
        match version_satisfies(required, actual) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Mismatch {
                required: required.to_string(),
                actual: actual.to_string(),
                source,
            }),
            Err(parse_err) => Err(Mismatch {
                required: format!("{required} (parse error: {parse_err})"),
                actual: actual.to_string(),
                source,
            }),
        }
    }

    /// Check a package manifest's own `engines` (`lpm` and `node`) using this
    /// policy's cached Node version without spawning a fresh probe or emitting
    /// warnings directly.
    pub fn check_package_engines(&self, pkg: &PackageJson) -> Result<Vec<String>, LpmError> {
        if pkg.engines.is_empty() {
            return Ok(Vec::new());
        }
        let lpm_result = check_lpm_engine(&pkg.engines);
        let node_result = pkg.engines.get("node").map_or(Ok(()), |required| {
            self.check_node_requirement(required, "package.json > engines.node".to_string())
        });
        if !self.engine_strict.root {
            let mut warnings = Vec::new();
            if let Err(msg) = &lpm_result {
                warnings.push(format!("{msg} (engine-strict disabled, ignoring)"));
            }
            if let Err(msg) = &node_result {
                warnings.push(format!("{msg} (engine-strict disabled, ignoring)"));
            }
            return Ok(warnings);
        }
        lpm_result.map_err(|m| m.into_error("lpm"))?;
        node_result.map_err(|m| m.into_error("node"))?;
        Ok(Vec::new())
    }

    /// Emit root engine mismatch warnings once per workspace root in human
    /// mode, sharing the same process-wide deduplication set as
    /// `enforce_root_with_policy`.
    pub fn emit_root_warnings_once(&self, warnings: &[String]) {
        if self.json_output {
            return;
        }
        for warning in warnings {
            emit_root_engine_warning_once(&self.script_cwd, warning);
        }
    }

    /// Format collected per-target dependency engine warnings using the same
    /// missing-node collapse and `MAX_DEPENDENCY_ENGINE_WARNINGS` cap as
    /// [`Self::warn_dependency_mismatch`] and [`Self::warn`].
    pub fn format_collected_dependency_warnings(
        &self,
        warnings: &[DependencyEngineWarning],
    ) -> Vec<String> {
        if warnings.is_empty() {
            return Vec::new();
        }
        let missing_node = self.effective_node_version().is_none();
        let mut emitted_missing_node = false;
        let mut emitted_dep = 0usize;
        let mut out = Vec::with_capacity(warnings.len());
        for warning in warnings {
            match warning {
                DependencyEngineWarning::Skipped(message) => {
                    out.push(message.clone());
                }
                DependencyEngineWarning::Mismatch(message) => {
                    if missing_node {
                        if !emitted_missing_node {
                            emitted_missing_node = true;
                            out.push(message.clone());
                        }
                        continue;
                    }
                    if emitted_dep < MAX_DEPENDENCY_ENGINE_WARNINGS {
                        out.push(message.clone());
                    } else if emitted_dep == MAX_DEPENDENCY_ENGINE_WARNINGS {
                        let suffix = if !self.engine_strict.root {
                            "engine-strict disabled, ignoring"
                        } else {
                            "set engine-strict = true to enforce"
                        };
                        out.push(format!(
                            "additional dependencies declare incompatible engines.node ({suffix})"
                        ));
                    }
                    emitted_dep += 1;
                }
            }
        }
        out
    }

    pub fn resolved_engine_strict(&self) -> ResolvedEngineStrict {
        self.engine_strict
    }

    pub fn enforce_dependency(
        &self,
        package_name: &str,
        package_version: &str,
        required: &str,
        optional: bool,
    ) -> Result<bool, LpmError> {
        match self.decide_dependency(package_name, package_version, required, optional)? {
            DependencyEngineDecision::Keep => Ok(true),
            DependencyEngineDecision::KeepWithWarning(warning) => {
                self.warn_dependency_mismatch(&warning);
                Ok(true)
            }
            DependencyEngineDecision::Skip(warning) => {
                self.warn(&warning);
                Ok(false)
            }
        }
    }

    /// Enforce `engines.node` for an already-materialized `lpm dlx` package:
    /// - The requested direct tool follows root enforcement (strict by default).
    /// - An installed optional package must still satisfy the current Node
    ///   whenever optional mismatch skipping is active (otherwise the cached
    ///   install would execute with an optional package that a fresh install
    ///   would have skipped).
    /// - Transitive required packages follow dependency enforcement.
    pub fn enforce_dlx_package(
        &self,
        package_name: &str,
        package_version: &str,
        required: &str,
        is_direct: bool,
        optional: bool,
    ) -> Result<(), LpmError> {
        if !is_direct && !optional {
            match self.enforce_dependency(package_name, package_version, required, false) {
                Ok(_) => return Ok(()),
                Err(LpmError::EngineMismatch(ctx)) => return Err(LpmError::RunEngineMismatch(ctx)),
                Err(err) => return Err(err),
            }
        }
        let source = format!("{package_name}@{package_version} > engines.node");
        let Err(mismatch) = self.check_node_requirement(required, source) else {
            return Ok(());
        };
        if optional {
            if self.skips_optional_mismatches()
                && (self.engine_strict.dependencies || self.effective_node_version().is_some())
            {
                return Err(mismatch.into_run_error("node"));
            }
            let suffix = if !self.engine_strict.root {
                "engine-strict disabled, ignoring"
            } else {
                "set engine-strict = true to enforce dependency engines"
            };
            self.warn_dependency_mismatch(&format!(
                "{package_name}@{package_version}: {mismatch} ({suffix})"
            ));
            return Ok(());
        }
        if !self.engine_strict.root {
            self.warn_dependency_mismatch(&format!(
                "{package_name}@{package_version}: {mismatch} (engine-strict disabled, ignoring)"
            ));
            return Ok(());
        }
        Err(mismatch.into_run_error("node"))
    }

    /// Decide one dependency's `engines.node` requirement without reporting it.
    pub fn decide_dependency(
        &self,
        package_name: &str,
        package_version: &str,
        required: &str,
        optional: bool,
    ) -> Result<DependencyEngineDecision, LpmError> {
        let source = format!("{package_name}@{package_version} > engines.node");
        let Err(mismatch) = self.check_node_requirement(required, source) else {
            return Ok(DependencyEngineDecision::Keep);
        };
        if optional {
            if self.skips_optional_mismatches()
                && (self.engine_strict.dependencies || self.effective_node_version().is_some())
            {
                return Ok(DependencyEngineDecision::Skip(format!(
                    "skipping optional {package_name}@{package_version}: {mismatch}"
                )));
            }
            let suffix = if !self.engine_strict.root {
                "engine-strict disabled, ignoring"
            } else {
                "set engine-strict = true to enforce dependency engines"
            };
            return Ok(DependencyEngineDecision::KeepWithWarning(format!(
                "{package_name}@{package_version}: {mismatch} ({suffix})"
            )));
        }
        if !self.engine_strict.dependencies {
            let suffix = if !self.engine_strict.root {
                "engine-strict disabled, ignoring"
            } else {
                "set engine-strict = true to enforce dependency engines"
            };
            return Ok(DependencyEngineDecision::KeepWithWarning(format!(
                "{package_name}@{package_version}: {mismatch} ({suffix})"
            )));
        }
        Err(mismatch.into_error("node"))
    }

    /// Whether a mismatch can remove an optional dependency from the install.
    pub fn skips_optional_mismatches(&self) -> bool {
        self.engine_strict.root
    }

    pub fn warn_dependency_mismatch(&self, warning: &str) {
        if self.effective_node_version().is_none() {
            if !self
                .emitted_missing_node_warning
                .swap(true, Ordering::Relaxed)
            {
                crate::install::report_capture::push_structured_warning(serde_json::json!({
                    "code": "engine_mismatch",
                    "message": warning,
                }));
                if !self.json_output {
                    output::warn(warning);
                }
            }
            return;
        }
        let prev = self.emitted_dep_warnings.fetch_add(1, Ordering::Relaxed);
        if prev < MAX_DEPENDENCY_ENGINE_WARNINGS {
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "engine_mismatch",
                "message": warning,
            }));
            if !self.json_output {
                output::warn(warning);
            }
        } else if prev == MAX_DEPENDENCY_ENGINE_WARNINGS {
            let suffix = if !self.engine_strict.root {
                "engine-strict disabled, ignoring"
            } else {
                "set engine-strict = true to enforce"
            };
            let summary =
                format!("additional dependencies declare incompatible engines.node ({suffix})");
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "engine_mismatch",
                "message": summary,
            }));
            if !self.json_output {
                output::warn(&summary);
            }
        }
    }

    pub fn warn(&self, warning: &str) {
        crate::install::report_capture::push_structured_warning(serde_json::json!({
            "code": "engine_mismatch",
            "message": warning,
        }));
        if !self.json_output {
            output::warn(warning);
        }
    }

    pub fn allows_dependency_materialization(&self, required: Option<&str>) -> bool {
        if !self.engine_strict.root {
            return true;
        }
        let Some(required) = required else {
            return true;
        };
        self.check_node_requirement(required, "dependency prefetch > engines.node".to_string())
            .is_ok()
    }

    /// [`Self::allows_dependency_materialization`] for tasks on the async runtime.
    ///
    /// The first decision that needs the Node version runs `node --version`.
    /// On a multi-threaded runtime the worker first hands its queued tasks to
    /// another thread, so the probe delays only this caller.
    pub fn allows_dependency_materialization_on_runtime(&self, required: Option<&str>) -> bool {
        let probes_node =
            self.engine_strict.root && required.is_some() && !self.node_resolution_is_ready();
        let multi_thread = tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        if probes_node && multi_thread {
            tokio::task::block_in_place(|| self.allows_dependency_materialization(required))
        } else {
            self.allows_dependency_materialization(required)
        }
    }

    pub fn freshness_key(&self, lockfile_content: &str) -> String {
        self.freshness_key_with_extra_constraints(lockfile_content, false)
    }

    pub fn freshness_key_with_extra_constraints(
        &self,
        lockfile_content: &str,
        has_extra_node_engines: bool,
    ) -> String {
        let version_ok = !lockfile_version(lockfile_content).is_some_and(|version| {
            version < lpm_lockfile::LOCKFILE_VERSION_WITH_DEPENDENCY_ENGINES
        });
        let has_node_engines = version_ok
            && (has_extra_node_engines || lockfile_has_dependency_node_engines(lockfile_content));
        self.freshness_key_from_flags(version_ok, has_node_engines)
    }

    pub fn freshness_key_from_flags(
        &self,
        lockfile_version_ok: bool,
        has_dependency_node_engines: bool,
    ) -> String {
        if !lockfile_version_ok {
            return "legacy".to_string();
        }
        if !has_dependency_node_engines {
            return "none".to_string();
        }
        self.constrained_freshness_key()
    }

    pub fn is_engine_checks_disabled(&self) -> bool {
        !self.engine_strict.root && !self.engine_strict.dependencies
    }

    pub fn is_json_output(&self) -> bool {
        self.json_output
    }

    pub fn freshness_prefix(&self) -> &'static str {
        if self.engine_strict.dependencies {
            "1:"
        } else if self.engine_strict.root {
            "w:"
        } else {
            "0:"
        }
    }

    pub fn constrained_freshness_key(&self) -> String {
        if !self.engine_strict.dependencies && !self.engine_strict.root {
            return "0:disabled".to_string();
        }
        let version = self.effective_node_version().unwrap_or("unknown");
        format!("{}{version}", self.freshness_prefix())
    }

    pub fn node_resolution_is_ready(&self) -> bool {
        self.effective_node.get().is_some()
    }

    pub fn probe_node_runtime_fingerprint(&self) -> Option<String> {
        match self.effective_node.get() {
            Some(resolution) => resolution.runtime_fingerprint().map(str::to_owned),
            None => probe_node_fingerprint_on_path(&self.script_cwd, &self.script_path),
        }
    }

    pub fn resolved_node_runtime_fingerprint(&self) -> Option<&str> {
        self.effective_node_resolution().runtime_fingerprint()
    }

    pub fn can_reuse_constrained_freshness_key(&self, key: &str) -> bool {
        let Some(version) = key.strip_prefix(self.freshness_prefix()) else {
            return false;
        };
        if !self.engine_strict.dependencies && !self.engine_strict.root && version == "disabled" {
            return true;
        }
        lpm_semver::Version::parse(version).is_ok()
    }
}

pub fn constrained_freshness_key_version(key: &str) -> Option<&str> {
    let version = key
        .strip_prefix("1:")
        .or_else(|| key.strip_prefix("w:"))
        .or_else(|| key.strip_prefix("0:"))?;
    lpm_semver::Version::parse(version).ok().map(|_| version)
}

pub fn lockfile_has_dependency_node_engines(content: &str) -> bool {
    content.lines().any(|line| {
        line.trim_start()
            .strip_prefix("node-engine")
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    })
}

pub(crate) fn lockfile_version(content: &str) -> Option<u32> {
    content.lines().find_map(|line| {
        line.trim()
            .strip_prefix("lockfile-version = ")?
            .parse()
            .ok()
    })
}

pub fn prepare_dependency_policy(
    start_dir: &Path,
    cli_no_engine_strict: bool,
    json_output: bool,
) -> Result<DependencyEnginePolicy, LpmError> {
    prepare_dependency_policy_reusing(
        start_dir,
        cli_no_engine_strict,
        json_output,
        NodeVersionReuse::recorded(None),
    )
}

/// Prepare the policy like [`prepare_dependency_policy`], using
/// `node_versions` in place of a Node probe while the binary is unchanged.
pub fn prepare_dependency_policy_reusing(
    start_dir: &Path,
    cli_no_engine_strict: bool,
    json_output: bool,
    node_versions: NodeVersionReuse,
) -> Result<DependencyEnginePolicy, LpmError> {
    let Some((root_dir, root_pkg)) = resolve_root_package(start_dir)? else {
        return Ok(DependencyEnginePolicy::new(
            start_dir.to_path_buf(),
            OsString::new(),
            ResolvedEngineStrict::explicit(false, EngineStrictSource::Default),
            json_output,
        ));
    };
    let engine_strict =
        engine_strict_config::resolve_policy(cli_no_engine_strict, Some(&root_dir), &root_pkg);
    let script_path = lpm_runner::bin_path::build_path_with_bins(&root_dir)?;
    let policy =
        DependencyEnginePolicy::new(root_dir, script_path.into(), engine_strict, json_output)
            .with_node_versions(node_versions);
    enforce_root_with_policy(&root_pkg, &policy)?;
    Ok(policy)
}

/// Prepare the policy for a standalone (non-workspace) root whose `PackageJson`,
/// `GlobalConfig`, and `RouteTable` are already loaded, avoiding duplicate ancestor
/// walks and `.npmrc` reads on the sync up-to-date fast lane.
pub fn prepare_dependency_policy_for_standalone_root_with_routes(
    root_dir: &Path,
    root_pkg: &PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    routes: &lpm_registry::RouteTable,
    cli_no_engine_strict: bool,
    json_output: bool,
    node_versions: NodeVersionReuse,
) -> Result<DependencyEnginePolicy, LpmError> {
    let engine_strict = engine_strict_config::resolve_policy_with_global_and_routes(
        cli_no_engine_strict,
        root_pkg,
        global,
        routes,
    );
    let script_path = lpm_runner::bin_path::build_path_with_bins(root_dir)?;
    let policy = DependencyEnginePolicy::new(
        root_dir.to_path_buf(),
        script_path.into(),
        engine_strict,
        json_output,
    )
    .with_node_versions(node_versions);
    enforce_root_with_policy(root_pkg, &policy)?;
    Ok(policy)
}

/// Build a policy for checking freshness keys without running the root gate
/// (used by `verifyDepsBeforeRun` workspace fast freshness checks).
pub fn dependency_policy_for_freshness_with_routes(
    root_dir: &Path,
    root_pkg: &PackageJson,
    global: &lpm_cli_config::GlobalConfig,
    routes: &lpm_registry::RouteTable,
    cli_no_engine_strict: bool,
    json_output: bool,
    node_versions: NodeVersionReuse,
) -> Result<DependencyEnginePolicy, LpmError> {
    let engine_strict = engine_strict_config::resolve_policy_with_global_and_routes(
        cli_no_engine_strict,
        root_pkg,
        global,
        routes,
    );
    let script_path = lpm_runner::bin_path::build_path_with_bins(root_dir)?;
    Ok(DependencyEnginePolicy::new(
        root_dir.to_path_buf(),
        script_path.into(),
        engine_strict,
        json_output,
    )
    .with_node_versions(node_versions))
}

pub fn prepare_dependency_policy_in_context(
    install_dir: &Path,
    policy_dir: &Path,
    cli_no_engine_strict: bool,
    json_output: bool,
    node_versions: NodeVersionReuse,
) -> Result<DependencyEnginePolicy, LpmError> {
    if install_dir == policy_dir {
        return prepare_dependency_policy_reusing(
            install_dir,
            cli_no_engine_strict,
            json_output,
            node_versions,
        );
    }
    let resolved_root = resolve_root_package(policy_dir)?;
    let (root_dir, root_pkg) = match resolved_root {
        Some((dir, package)) => (Some(dir), package),
        None => (None, PackageJson::default()),
    };
    let engine_strict =
        engine_strict_config::resolve_policy(cli_no_engine_strict, root_dir.as_deref(), &root_pkg);
    let script_path = lpm_runner::bin_path::build_path_with_bins(install_dir)?;
    Ok(DependencyEnginePolicy::new(
        install_dir.to_path_buf(),
        script_path.into(),
        engine_strict,
        json_output,
    )
    .with_node_versions(node_versions))
}

pub fn dependency_policy_for_command(
    cwd: &Path,
    policy_dir: &Path,
    command: &std::process::Command,
    json_output: bool,
) -> Result<DependencyEnginePolicy, LpmError> {
    let resolved_root = resolve_root_package(policy_dir)?;
    let (root_dir, root_pkg) = match resolved_root {
        Some((dir, package)) => (Some(dir), package),
        None => (None, PackageJson::default()),
    };
    let engine_strict = engine_strict_config::resolve_policy(false, root_dir.as_deref(), &root_pkg);
    let path = command
        .get_envs()
        .find_map(|(key, value)| (key == "PATH").then_some(value).flatten())
        .ok_or_else(|| LpmError::Internal("tool command has no execution PATH".into()))?;
    Ok(DependencyEnginePolicy::new(
        cwd.to_path_buf(),
        path.to_os_string(),
        engine_strict,
        json_output,
    )
    .with_node_versions(NodeVersionReuse::recorded(None)))
}

/// Run the engine gate for `start_dir`.
///
/// Walks up to the workspace root (or uses `start_dir` for a single-
/// package project) for both:
/// 1. The `engines` block to enforce.
/// 2. The `lpm.engineStrict` opt-out source (so a member dir
///    invocation honors the root's setting).
///
/// Returns:
/// - `Ok(())` when every constraint is satisfied, when `engineStrict`
///   resolves to `false`, or when no `package.json` exists at or above
///   `start_dir`.
/// - `Err(LpmError::EngineMismatch)` when a constraint is violated and
///   `engineStrict` is `true`. The structured error carries the
///   `engine_mismatch` code so `--json` consumers can branch on it.
///
/// `cli_no_engine_strict` is the value of the `--no-engine-strict`
/// flag for this invocation. `json_output` suppresses stderr warnings
/// (machine-readable mode); hard failures still propagate via the
/// error envelope.
pub fn enforce(
    start_dir: &Path,
    cli_no_engine_strict: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    prepare_dependency_policy(start_dir, cli_no_engine_strict, json_output).map(|_| ())
}

/// Validate a resolved script Node against an engine requirement.
pub fn enforce_resolved_node_for_run(
    requirement: RootNodeEngineRequirement,
    effective_node: PathNodeResolution,
    json_output: bool,
) -> Result<(), LpmError> {
    enforce_resolved_node_requirement_for_run(
        requirement.required,
        requirement.engine_strict,
        "package.json > engines.node".to_string(),
        effective_node,
        json_output,
    )
}

pub fn enforce_resolved_node_requirement_for_run(
    required: String,
    engine_strict: bool,
    source: String,
    effective_node: PathNodeResolution,
    json_output: bool,
) -> Result<(), LpmError> {
    let policy = DependencyEnginePolicy::with_resolved_node(
        effective_node,
        ResolvedEngineStrict::explicit(engine_strict, EngineStrictSource::Default),
        json_output,
    );
    let result = policy.check_node_requirement(&required, source);

    if !engine_strict {
        if let Err(mismatch) = result {
            let warning = format!("{mismatch} (engine-strict disabled, ignoring)");
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "engine_mismatch",
                "message": warning,
            }));
            if !json_output {
                output::warn(&warning);
            }
        }
        return Ok(());
    }

    result.map_err(|mismatch| mismatch.into_run_error("node"))
}

pub fn resolve_root_node_engine_requirement(
    start_dir: &Path,
) -> Result<Option<RootNodeEngineRequirement>, LpmError> {
    let global = lpm_cli_config::GlobalConfig::load();
    resolve_root_node_engine_requirement_with_global(start_dir, &global)
}

pub fn resolve_root_node_engine_requirement_with_global(
    start_dir: &Path,
    global: &lpm_cli_config::GlobalConfig,
) -> Result<Option<RootNodeEngineRequirement>, LpmError> {
    let Some((root_dir, root_pkg)) = resolve_root_package(start_dir)? else {
        return Ok(None);
    };
    Ok(root_pkg
        .engines
        .get("node")
        .map(|required| RootNodeEngineRequirement {
            required: required.clone(),
            engine_strict: engine_strict_config::resolve_for_root_in_dir_with_global(
                false, &root_dir, &root_pkg, global,
            ),
        }))
}

pub fn resolve_root_node_engine_requirement_from_package(
    root_dir: &Path,
    root_package: &PackageJson,
    global: &lpm_cli_config::GlobalConfig,
) -> Option<RootNodeEngineRequirement> {
    root_package
        .engines
        .get("node")
        .map(|required| RootNodeEngineRequirement {
            required: required.clone(),
            engine_strict: engine_strict_config::resolve_for_root_in_dir_with_global(
                false,
                root_dir,
                root_package,
                global,
            ),
        })
}

pub fn resolve_execution_node_engine_requirements(
    start_dir: &Path,
) -> Result<Vec<NodeEngineRequirement>, LpmError> {
    resolve_execution_node_engine_requirements_with_override(start_dir, false)
}

pub fn resolve_execution_node_engine_requirements_with_override(
    start_dir: &Path,
    cli_no_engine_strict: bool,
) -> Result<Vec<NodeEngineRequirement>, LpmError> {
    resolve_execution_node_engine_requirements_with_context(
        start_dir,
        cli_no_engine_strict,
        &PreloadedProjectContext::default(),
    )
}

pub fn resolve_execution_node_engine_requirements_with_context(
    start_dir: &Path,
    cli_no_engine_strict: bool,
    context: &PreloadedProjectContext<'_>,
) -> Result<Vec<NodeEngineRequirement>, LpmError> {
    let owned_workspace;
    let workspace_ref: Option<(&Path, &PackageJson)> = match context.workspace_root {
        Some(known) => known,
        None => {
            owned_workspace =
                crate::workspace_discovery_cache::find_workspace_root_package(start_dir).map_err(
                    |error| LpmError::Workspace(format!("could not discover workspace: {error}")),
                )?;
            owned_workspace
                .as_ref()
                .map(|(root, pkg)| (root.as_path(), pkg))
        }
    };
    let (root_dir, root_pkg) = match workspace_ref {
        Some((root, root_package)) => (root, root_package),
        None => {
            let owned_pkg;
            let package: &PackageJson = match context.package {
                PreloadedPackage::Parsed(pkg) => pkg,
                PreloadedPackage::Absent => return Ok(Vec::new()),
                PreloadedPackage::Unprobed => {
                    let package_path = start_dir.join("package.json");
                    if !package_path.exists() {
                        return Ok(Vec::new());
                    }
                    owned_pkg = read_package_json(&package_path).map_err(|error| {
                        LpmError::Workspace(format!("could not read package.json: {error}"))
                    })?;
                    &owned_pkg
                }
            };
            let Some(required) = package.engines.get("node") else {
                return Ok(Vec::new());
            };
            let engine_strict = engine_strict_config::resolve_for_root_in_dir(
                cli_no_engine_strict,
                start_dir,
                package,
            );
            return Ok(vec![NodeEngineRequirement {
                required: required.clone(),
                engine_strict,
                source: "package.json > engines.node".to_string(),
            }]);
        }
    };
    let owned_member_package;
    let member_package: Option<&PackageJson> =
        if !lpm_workspace::is_same_directory(start_dir, root_dir) {
            match context.package {
                PreloadedPackage::Parsed(pkg) => Some(pkg),
                PreloadedPackage::Absent => None,
                PreloadedPackage::Unprobed => {
                    let package_path = start_dir.join("package.json");
                    if package_path.exists() {
                        owned_member_package =
                            read_package_json(&package_path).map_err(|error| {
                                LpmError::Workspace(format!("could not read package.json: {error}"))
                            })?;
                        Some(&owned_member_package)
                    } else {
                        None
                    }
                }
            }
        } else {
            None
        };
    let has_node_engine = root_pkg.engines.contains_key("node")
        || member_package.is_some_and(|pkg| pkg.engines.contains_key("node"));
    if !has_node_engine {
        return Ok(Vec::new());
    }
    let engine_strict =
        engine_strict_config::resolve_for_root_in_dir(cli_no_engine_strict, root_dir, root_pkg);
    Ok(workspace_node_engine_requirements(
        root_pkg,
        member_package,
        engine_strict,
    ))
}

pub fn workspace_node_engine_requirements(
    root_package: &PackageJson,
    member_package: Option<&PackageJson>,
    engine_strict: bool,
) -> Vec<NodeEngineRequirement> {
    let mut requirements = Vec::with_capacity(2);
    if let Some(required) = root_package.engines.get("node") {
        requirements.push(NodeEngineRequirement {
            required: required.clone(),
            engine_strict,
            source: "workspace root package.json > engines.node".to_string(),
        });
    }
    if let Some(required) = member_package.and_then(|package| package.engines.get("node"))
        && !requirements
            .iter()
            .any(|requirement| requirement.required == *required)
    {
        requirements.push(NodeEngineRequirement {
            required: required.clone(),
            engine_strict,
            source: "service package.json > engines.node".to_string(),
        });
    }
    requirements
}

/// Variant that takes the already-resolved root + manifest. Use this
/// at call sites that have parsed the workspace themselves to avoid a
/// second discovery pass.
pub fn enforce_with_root(
    root_dir: &Path,
    root_pkg: &PackageJson,
    engine_strict: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let script_path = lpm_runner::bin_path::build_path_with_bins(root_dir)?;
    let policy = DependencyEnginePolicy::new(
        root_dir.to_path_buf(),
        script_path.into(),
        ResolvedEngineStrict::explicit(engine_strict, EngineStrictSource::Default),
        json_output,
    );
    enforce_root_with_policy(root_pkg, &policy)
}

fn emit_root_engine_warning_once(root_dir: &Path, warning: &str) {
    static EMITTED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(PathBuf, String)>>,
    > = std::sync::OnceLock::new();
    let should_emit = {
        let mut guard = EMITTED
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert((root_dir.to_path_buf(), warning.to_string()))
    };
    if should_emit {
        output::warn(warning);
    }
}

fn enforce_root_with_policy(
    root_pkg: &PackageJson,
    policy: &DependencyEnginePolicy,
) -> Result<(), LpmError> {
    // Manifest-compat warnings always run — regardless of whether
    // `engines` is set, because the detector also surfaces
    // `pnpm.overrides` / `pnpm.patchedDependencies` drift that has
    // nothing to do with the engines block. Silenced under `--json`
    // so the stdout JSON contract stays clean; automation pulls the
    // same signals from `lpm doctor --json`.
    emit_manifest_compat_warnings(&policy.script_cwd, root_pkg, policy.json_output);

    if let Some(unhonored) = unhonored_workspace_yaml_patches(&policy.script_cwd, root_pkg) {
        return Err(LpmError::Config(format!(
            "pnpm-workspace.yaml declares `patchedDependencies` ({}) that LPM cannot apply without integrity-pinned `lpm.patchedDependencies`; run `lpm migrate` to translate them or re-author them with `lpm patch`",
            unhonored.join(", ")
        )));
    }

    if root_pkg.engines.is_empty() {
        return Ok(());
    }

    let lpm_result = check_lpm_engine(&root_pkg.engines);
    let node_result = root_pkg.engines.get("node").map_or(Ok(()), |required| {
        policy.check_node_requirement(required, "package.json > engines.node".to_string())
    });

    if !policy.engine_strict.root {
        // Soft mode: surface mismatches as structured warnings (for `--json`)
        // and once per workspace root on stderr in human mode, never abort.
        let emit_once = |msg: &str| {
            let warning = format!("{msg} (engine-strict disabled, ignoring)");
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": "engine_mismatch",
                "message": warning,
            }));
            if policy.json_output {
                return;
            }
            emit_root_engine_warning_once(&policy.script_cwd, &warning);
        };
        if let Err(msg) = &lpm_result {
            emit_once(&msg.to_string());
        }
        if let Err(msg) = &node_result {
            emit_once(&msg.to_string());
        }
        return Ok(());
    }

    // Hard mode: first failure wins. lpm before node so the user sees
    // the version-pinning issue before the runtime one.
    lpm_result.map_err(|m| m.into_error("lpm"))?;
    node_result.map_err(|m| m.into_error("node"))?;
    Ok(())
}

/// Walk up from `start_dir` to the workspace root (or use `start_dir`
/// directly for a single-package project), returning the directory +
/// parsed `PackageJson`.
///
/// Returns `Ok(None)` when there is no `package.json` at `start_dir`
/// AND no workspace root above. This is the supported state for
/// `lpm add`'s plain source copy into a manifest-less directory; the
/// gate skips silently rather than blocking the flow.
fn resolve_root_package(start_dir: &Path) -> Result<Option<(PathBuf, PackageJson)>, LpmError> {
    if let Some(root) = crate::workspace_discovery_cache::find_workspace_root_package(start_dir)
        .map_err(|e| LpmError::Workspace(format!("could not discover workspace: {e}")))?
    {
        return Ok(Some(root));
    }
    let pkg_json = start_dir.join("package.json");
    if !pkg_json.exists() {
        return Ok(None);
    }
    let mut pkg = read_package_json(&pkg_json)
        .map_err(|e| LpmError::Workspace(format!("could not read package.json: {e}")))?;
    lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(start_dir, &mut pkg)
        .map_err(|e| LpmError::Workspace(format!("could not read pnpm-workspace.yaml: {e}")))?;
    Ok(Some((start_dir.to_path_buf(), pkg)))
}

/// Internal mismatch description. Converted to the command-appropriate
/// structured engine mismatch at the boundary.
struct Mismatch {
    required: String,
    actual: String,
    source: String,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "engine '{}' (required) does not satisfy actual {} (from {})",
            self.required, self.actual, self.source
        )
    }
}

impl Mismatch {
    fn into_error(self, engine: &str) -> LpmError {
        LpmError::EngineMismatch(Box::new(lpm_common::EngineMismatchErrorContext {
            engine: engine.to_string(),
            required: self.required,
            actual: self.actual,
            from: self.source,
        }))
    }

    fn into_run_error(self, engine: &str) -> LpmError {
        LpmError::RunEngineMismatch(Box::new(lpm_common::EngineMismatchErrorContext {
            engine: engine.to_string(),
            required: self.required,
            actual: self.actual,
            from: self.source,
        }))
    }
}

/// Compare `engines.lpm` against the running CLI's compatibility version.
fn check_lpm_engine(engines: &HashMap<String, String>) -> Result<(), Mismatch> {
    let Some(required) = engines.get("lpm") else {
        return Ok(());
    };
    let actual = crate::build_version::engine_compatibility_version();
    match version_satisfies(required, actual) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Mismatch {
            required: required.clone(),
            actual: actual.to_string(),
            source: "package.json > engines.lpm".to_string(),
        }),
        // Unparseable constraint — treat as mismatch so the user fixes
        // their manifest. Otherwise a typo like "engines.lpm = '>=1,0'"
        // would silently pass.
        Err(parse_err) => Err(Mismatch {
            required: format!("{required} (parse error: {parse_err})"),
            actual: actual.to_string(),
            source: "package.json > engines.lpm".to_string(),
        }),
    }
}

/// Parse `required` as a semver range and `actual` as a version, then
/// check satisfaction. Returns the inner `Result` from semver parsing
/// so the caller can surface unparseable constraints distinctly from
/// failed matches.
pub fn version_satisfies(required: &str, actual: &str) -> Result<bool, String> {
    let req = lpm_semver::VersionReq::parse(required)
        .map_err(|e| format!("could not parse range '{required}': {e}"))?;
    let version = lpm_semver::Version::parse(actual)
        .map_err(|e| format!("could not parse version '{actual}': {e}"))?;
    Ok(req.matches(&version))
}

fn compatible_node_selector_hint(required: &str) -> String {
    let Ok(requirement) = lpm_semver::VersionReq::parse(required) else {
        return NEUTRAL_NODE_SELECTOR_HINT.to_string();
    };

    for major in [DEFAULT_NODE_SELECTOR_HINT, "24", "20", "18", "16"] {
        let Ok(candidate) = lpm_semver::Version::parse(&format!("{major}.999.999")) else {
            continue;
        };
        if requirement.matches(&candidate) {
            return major.to_string();
        }
    }

    for token in required.split(|character: char| character.is_whitespace() || character == '|') {
        let candidate = token.trim_matches(|character| {
            matches!(character, '<' | '>' | '=' | '^' | '~' | ',' | '(' | ')')
        });
        let candidate = candidate.strip_prefix('v').unwrap_or(candidate);
        let Ok(version) = lpm_semver::Version::parse(candidate) else {
            continue;
        };
        if requirement.matches(&version) {
            return candidate.to_string();
        }
    }

    NEUTRAL_NODE_SELECTOR_HINT.to_string()
}

/// Emit one stderr warning per [`lpm_workspace::ManifestCompatIssue`]
/// returned by `pkg.manifest_compat_issues()`. Silenced under JSON
/// output so the stdout JSON contract stays clean — automation
/// pipelines should consume the same signals from `lpm doctor --json`,
/// where each issue lands as a `Check::warn` with its stable code.
///
/// Renders each issue as a slim warning plus a dimmed `fix:` detail row.
fn normalize_patch_rel_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    if trimmed.len() == normalized.len() {
        normalized
    } else {
        trimmed.to_owned()
    }
}

fn pnpm_patch_entry_is_mirrored(project_dir: &Path, pkg: &PackageJson, key: &str) -> bool {
    let Some(pnpm_path) = pkg
        .pnpm
        .as_ref()
        .and_then(|p| p.patched_dependencies.as_object())
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    let lpm_patches = pkg.lpm.as_ref().map(|l| &l.patched_dependencies);
    let cleaned_key = key.split('(').next().unwrap_or(key);
    let Some(entry) = lpm_patches.and_then(|m| {
        m.get(key)
            .or_else(|| (cleaned_key != key).then(|| m.get(cleaned_key)).flatten())
    }) else {
        return false;
    };
    let norm_lpm = normalize_patch_rel_path(&entry.path);
    let norm_pnpm = normalize_patch_rel_path(pnpm_path);
    if norm_lpm == norm_pnpm {
        return true;
    }
    // `lpm migrate` copies custom-named YAML patches into `patches/<safe_key>.patch`
    // while recording integrity; compare via the capability-confined, regular-file,
    // size-capped helper so unsafe paths, symlinks, and device/FIFO nodes fail closed.
    let lpm_hash = crate::patch_fs::patch_artifact_sha256(project_dir, &norm_lpm).ok();
    let pnpm_hash = crate::patch_fs::patch_artifact_sha256(project_dir, &norm_pnpm).ok();
    matches!((lpm_hash, pnpm_hash), (Some(a), Some(b)) if a == b)
}

fn unhonored_workspace_yaml_patches(project_dir: &Path, pkg: &PackageJson) -> Option<Vec<String>> {
    if pkg.workspace_yaml_patched_dependency_keys.is_empty() {
        return None;
    }
    let mut entries: Vec<String> = pkg
        .workspace_yaml_patched_dependency_keys
        .iter()
        .filter(|key| !pnpm_patch_entry_is_mirrored(project_dir, pkg, key))
        .cloned()
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort();
    Some(entries)
}

pub fn filter_manifest_compat_issues(
    project_dir: &Path,
    pkg: &PackageJson,
) -> Vec<lpm_workspace::ManifestCompatIssue> {
    pkg.manifest_compat_issues()
        .into_iter()
        .filter_map(|mut issue| {
            if issue.code != "pnpm_patches_drift" {
                return Some(issue);
            }
            let remaining: Vec<String> = issue
                .entries
                .iter()
                .filter(|key| !pnpm_patch_entry_is_mirrored(project_dir, pkg, key))
                .cloned()
                .collect();
            if remaining.is_empty() {
                return None;
            }
            if remaining.len() != issue.entries.len() {
                let all_from_yaml = remaining
                    .iter()
                    .all(|k| pkg.workspace_yaml_patched_dependency_keys.contains(k));
                let any_from_yaml = remaining
                    .iter()
                    .any(|k| pkg.workspace_yaml_patched_dependency_keys.contains(k));
                let preview = if remaining.len() <= 3 {
                    remaining.join(", ")
                } else {
                    format!(
                        "{}, and {} more",
                        remaining[..3].join(", "),
                        remaining.len() - 3
                    )
                };
                let plural = if remaining.len() == 1 { "y" } else { "ies" };
                issue.detail = if all_from_yaml {
                    format!(
                        "pnpm-workspace.yaml has {} `patchedDependencies` entr{plural} that LPM doesn't honor: {preview}",
                        remaining.len()
                    )
                } else if any_from_yaml {
                    format!(
                        "package.json and pnpm-workspace.yaml have {} `patchedDependencies` entr{plural} that LPM doesn't honor: {preview}",
                        remaining.len()
                    )
                } else {
                    format!(
                        "package.json has {} `pnpm.patchedDependencies` entr{plural} that LPM doesn't honor: {preview}",
                        remaining.len()
                    )
                };
                issue.entries = remaining;
            }
            Some(issue)
        })
        .collect()
}

fn emit_manifest_compat_warnings(project_dir: &Path, pkg: &PackageJson, json_output: bool) {
    let issues = filter_manifest_compat_issues(project_dir, pkg);
    if json_output {
        for issue in issues {
            crate::install::report_capture::push_structured_warning(serde_json::json!({
                "code": issue.code,
                "message": issue.detail,
                "remediation": issue.remediation,
                "entries": issue.entries,
            }));
        }
        return;
    }
    // Recursive workspace installs run this preflight once per target
    // against the same workspace-root manifest; dedupe so each issue
    // is reported once per process instead of once per target.
    static EMITTED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    for issue in issues {
        let first_emission = EMITTED
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(issue.detail.clone());
        if first_emission {
            output::warn(&issue.detail);
            output::field("fix", &issue.remediation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use tempfile::tempdir;

    fn engines(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn compatible_node_selector_prefers_default_for_open_lower_bound() {
        assert_eq!(compatible_node_selector_hint(">=18"), "22");
    }

    #[test]
    fn compatible_node_selector_uses_caret_major() {
        assert_eq!(compatible_node_selector_hint("^20"), "20");
    }

    #[test]
    fn compatible_node_selector_uses_wildcard_major() {
        assert_eq!(compatible_node_selector_hint("20.x"), "20");
    }

    #[test]
    fn compatible_node_selector_stays_below_upper_bound() {
        assert_eq!(compatible_node_selector_hint("<22"), "20");
    }

    #[test]
    fn compatible_node_selector_uses_neutral_hint_for_invalid_range() {
        assert_eq!(
            compatible_node_selector_hint("not-a-range"),
            "<matching-version>"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolving_node_on_a_runtime_worker_does_not_hold_other_tasks() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::time::{Duration, Instant};

        let bin = tempdir().unwrap();
        let node = bin.path().join("node");
        fs::write(&node, "#!/bin/sh\n/bin/sleep 1\necho v22.0.0\n").unwrap();
        fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
        let policy = std::sync::Arc::new(DependencyEnginePolicy::new(
            bin.path().to_path_buf(),
            bin.path().as_os_str().to_owned(),
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        ));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            let checking = tokio::spawn({
                let policy = std::sync::Arc::clone(&policy);
                async move { policy.allows_dependency_materialization_on_runtime(Some(">=20")) }
            });
            std::thread::sleep(Duration::from_millis(200));
            let started = Instant::now();
            tokio::spawn(async {}).await.unwrap();
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "another task waited {:?} for the Node probe",
                started.elapsed()
            );
            assert!(checking.await.unwrap());
        });
    }

    #[test]
    fn empty_engines_passes() {
        let dir = tempdir().unwrap();
        let pkg = PackageJson::default();
        assert!(enforce_with_root(dir.path(), &pkg, true, false).is_ok());
    }

    #[test]
    fn workspace_engine_requirements_reuse_parsed_root_and_member_manifests() {
        let root = PackageJson {
            engines: engines(&[("node", ">=20")]),
            ..Default::default()
        };
        let member = PackageJson {
            engines: engines(&[("node", "^22")]),
            ..Default::default()
        };

        let requirements = workspace_node_engine_requirements(&root, Some(&member), true);

        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].required, ">=20");
        assert_eq!(requirements[1].required, "^22");
        assert_eq!(
            requirements[0].source,
            "workspace root package.json > engines.node"
        );
        assert_eq!(
            requirements[1].source,
            "service package.json > engines.node"
        );
    }

    #[test]
    fn workspace_engine_requirements_deduplicate_equal_constraints() {
        let root = PackageJson {
            engines: engines(&[("node", "^22")]),
            ..Default::default()
        };
        let member = root.clone();

        let requirements = workspace_node_engine_requirements(&root, Some(&member), true);

        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].required, "^22");
    }

    #[test]
    fn lpm_engine_satisfied_passes() {
        let cur = crate::build_version::engine_compatibility_version();
        let pkg = PackageJson {
            engines: engines(&[("lpm", &format!(">={cur}"))]),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        assert!(enforce_with_root(dir.path(), &pkg, true, true).is_ok());
    }

    #[test]
    fn nightly_build_satisfies_workspace_stable_lpm_engine_floor() {
        let pkg = PackageJson {
            engines: engines(&[("lpm", concat!(">=", env!("CARGO_PKG_VERSION")))]),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        assert!(enforce_with_root(dir.path(), &pkg, true, true).is_ok());
    }

    #[test]
    fn lpm_engine_mismatch_aborts() {
        let pkg = PackageJson {
            engines: engines(&[("lpm", ">=999.0.0")]),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        let err = enforce_with_root(dir.path(), &pkg, true, true).unwrap_err();
        match err {
            LpmError::EngineMismatch(mismatch) => {
                assert_eq!(mismatch.engine, "lpm");
                assert_eq!(mismatch.required, ">=999.0.0");
                assert!(mismatch.from.contains("engines.lpm"));
            }
            other => panic!("expected EngineMismatch, got {other:?}"),
        }
    }

    #[test]
    fn lpm_engine_mismatch_warns_under_soft_mode() {
        let pkg = PackageJson {
            engines: engines(&[("lpm", ">=999.0.0")]),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        // engine_strict = false → no error.
        assert!(enforce_with_root(dir.path(), &pkg, false, true).is_ok());
    }

    #[test]
    fn unparseable_lpm_engine_aborts_in_strict_mode() {
        let pkg = PackageJson {
            engines: engines(&[("lpm", "not-a-range")]),
            ..Default::default()
        };
        let dir = tempdir().unwrap();
        let err = enforce_with_root(dir.path(), &pkg, true, true).unwrap_err();
        assert!(matches!(err, LpmError::EngineMismatch(_)));
    }

    #[test]
    fn enforce_walks_up_to_workspace_root() {
        // Workspace root with engines.lpm = ">=999"; member dir
        // without engines. Running enforce(member) must read the
        // root and fail.
        let root = tempdir().unwrap();
        let member = root.path().join("packages").join("foo");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "engines": {"lpm": ">=999.0.0"}
            }"#,
        )
        .unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name": "foo", "version": "0.0.0"}"#,
        )
        .unwrap();

        let result = enforce(&member, false, true);
        assert!(matches!(result, Err(LpmError::EngineMismatch(_))));
    }

    /// Regression: workspace-root `lpm.engineStrict = false` must
    /// suppress the gate for invocations from any member directory.
    /// Pre-fix, `engine_strict_config::from_package_json` read the
    /// member's manifest directly, ignoring the root's opt-out.
    #[test]
    fn workspace_root_engine_strict_false_honored_from_member() {
        let root = tempdir().unwrap();
        let member = root.path().join("packages").join("foo");
        fs::create_dir_all(&member).unwrap();
        // Root: engines mismatch + engineStrict = false (opt-out).
        fs::write(
            root.path().join("package.json"),
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "engines": {"lpm": ">=999.0.0"},
                "lpm": {"engineStrict": false}
            }"#,
        )
        .unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name": "foo", "version": "0.0.0"}"#,
        )
        .unwrap();

        // Run from the member dir (cwd-style). Must NOT abort.
        let result = enforce(&member, false, true);
        assert!(
            result.is_ok(),
            "root engineStrict=false must suppress the gate from member dir; got {result:?}"
        );
    }

    /// Regression: workspace-root `engineStrict = true` (explicit)
    /// from member dir behaves the same as default — gate enforces.
    #[test]
    fn workspace_root_engine_strict_true_explicit_enforces_from_member() {
        let root = tempdir().unwrap();
        let member = root.path().join("packages").join("foo");
        fs::create_dir_all(&member).unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{
                "name": "root",
                "workspaces": ["packages/*"],
                "engines": {"lpm": ">=999.0.0"},
                "lpm": {"engineStrict": true}
            }"#,
        )
        .unwrap();
        fs::write(
            member.join("package.json"),
            r#"{"name": "foo", "version": "0.0.0"}"#,
        )
        .unwrap();
        let result = enforce(&member, false, true);
        assert!(matches!(result, Err(LpmError::EngineMismatch(_))));
    }

    /// Regression: `lpm add` into a directory without a `package.json`
    /// is a supported flow (plain source copy). The gate must skip
    /// silently rather than block with a NotFound.
    #[test]
    fn no_package_json_anywhere_skips_gate() {
        let dir = tempdir().unwrap();
        // No package.json exists anywhere in the tree.
        let result = enforce(dir.path(), false, true);
        assert!(
            result.is_ok(),
            "no package.json must not block the gate; got {result:?}"
        );
    }

    #[test]
    fn version_satisfies_caret() {
        assert!(version_satisfies("^1.2.3", "1.5.0").unwrap());
        assert!(!version_satisfies("^1.2.3", "2.0.0").unwrap());
    }

    #[test]
    fn version_satisfies_gte() {
        assert!(version_satisfies(">=22.0.0", "22.5.0").unwrap());
        assert!(!version_satisfies(">=22.0.0", "20.18.0").unwrap());
    }

    #[test]
    fn version_satisfies_unparseable_range_errors() {
        assert!(version_satisfies("not a range", "1.0.0").is_err());
    }

    #[test]
    fn version_satisfies_unparseable_version_errors() {
        assert!(version_satisfies(">=1.0.0", "not a version").is_err());
    }

    #[test]
    fn legacy_lockfile_uses_migration_freshness_without_resolving_node() {
        let policy = DependencyEnginePolicy::new(
            PathBuf::new(),
            OsString::new(),
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        );

        assert_eq!(policy.freshness_key("lockfile-version = 5\n"), "legacy");
        assert!(policy.effective_node.get().is_none());
    }

    #[test]
    fn current_unconstrained_lockfile_preserves_existing_freshness() {
        let policy = DependencyEnginePolicy::new(
            PathBuf::new(),
            OsString::new(),
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        );
        let lockfile = format!("lockfile-version = {}\n", lpm_lockfile::LOCKFILE_VERSION);

        assert_eq!(policy.freshness_key(&lockfile), "none");
        assert!(policy.effective_node.get().is_none());
    }

    #[test]
    fn unknown_node_version_is_never_reused_from_fingerprint_cache() {
        let policy = DependencyEnginePolicy::new(
            PathBuf::new(),
            OsString::new(),
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        );

        assert!(!policy.can_reuse_constrained_freshness_key("1:unknown"));
    }

    #[cfg(unix)]
    #[test]
    fn default_split_warns_on_required_dep_skips_optional_dep_and_enforces_root() {
        let bin = tempdir().unwrap();
        let strict_policy = DependencyEnginePolicy::for_test_recorded_node(bin.path(), "20.11.0");
        let default_split_policy = DependencyEnginePolicy::new(
            strict_policy.script_cwd.clone(),
            strict_policy.script_path.clone(),
            ResolvedEngineStrict::default_split(),
            true,
        )
        .with_node_versions(NodeVersionReuse::recorded(Some(ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(&strict_policy.script_cwd, &strict_policy.script_path)
                .unwrap(),
            "20.11.0",
        ))));

        let bad_root = PackageJson {
            engines: engines(&[("node", ">=999.0.0")]),
            ..Default::default()
        };
        assert!(matches!(
            enforce_root_with_policy(&bad_root, &default_split_policy),
            Err(LpmError::EngineMismatch(_))
        ));

        match default_split_policy
            .decide_dependency("dep-a", "1.0.0", ">=999.0.0", false)
            .unwrap()
        {
            DependencyEngineDecision::KeepWithWarning(msg) => {
                assert!(msg.contains("dep-a@1.0.0"), "{msg}");
                assert!(msg.contains("engine-strict = true"), "{msg}");
            }
            other => panic!("expected KeepWithWarning under default split, got {other:?}"),
        }

        assert!(matches!(
            default_split_policy
                .decide_dependency("dep-opt", "1.0.0", ">=999.0.0", true)
                .unwrap(),
            DependencyEngineDecision::Skip(_)
        ));
        assert_eq!(
            default_split_policy.constrained_freshness_key(),
            "w:20.11.0"
        );
        assert!(default_split_policy.can_reuse_constrained_freshness_key("w:20.11.0"));
        assert!(!default_split_policy.can_reuse_constrained_freshness_key("1:20.11.0"));
        assert!(!default_split_policy.can_reuse_constrained_freshness_key("0:20.11.0"));

        assert!(matches!(
            strict_policy.decide_dependency("dep-a", "1.0.0", ">=999.0.0", false),
            Err(LpmError::EngineMismatch(_))
        ));
        assert!(matches!(
            strict_policy
                .decide_dependency("dep-opt", "1.0.0", ">=999.0.0", true)
                .unwrap(),
            DependencyEngineDecision::Skip(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dlx_policy_enforces_direct_tool_and_installed_optional_while_warning_transitive() {
        let bin = tempdir().unwrap();
        let strict_policy = DependencyEnginePolicy::for_test_recorded_node(bin.path(), "20.11.0");
        let default_split_policy = DependencyEnginePolicy::new(
            strict_policy.script_cwd.clone(),
            strict_policy.script_path.clone(),
            ResolvedEngineStrict::default_split(),
            true,
        )
        .with_node_versions(NodeVersionReuse::recorded(Some(ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(&strict_policy.script_cwd, &strict_policy.script_path)
                .unwrap(),
            "20.11.0",
        ))));

        let direct_err = default_split_policy
            .enforce_dlx_package("tool", "2.0.0", ">=999.0.0", true, false)
            .unwrap_err();
        assert!(matches!(direct_err, LpmError::RunEngineMismatch(_)));
        assert_eq!(direct_err.error_code(), "engine_mismatch");
        assert!(
            default_split_policy
                .enforce_dlx_package("tool", "1.0.0", ">=999.0.0", false, false)
                .is_ok()
        );
        assert!(matches!(
            default_split_policy.enforce_dlx_package("opt-dep", "1.0.0", ">=999.0.0", false, true),
            Err(LpmError::RunEngineMismatch(_))
        ));
    }

    #[test]
    fn default_split_keeps_optional_dependency_when_node_is_missing_from_path() {
        let empty = tempdir().unwrap();
        let policy = DependencyEnginePolicy::new(
            empty.path().to_path_buf(),
            OsString::new(),
            ResolvedEngineStrict::default_split(),
            true,
        );
        assert!(matches!(
            policy
                .decide_dependency("opt-native", "1.0.0", ">=20.0.0", true)
                .unwrap(),
            DependencyEngineDecision::KeepWithWarning(_)
        ));
    }

    /// A sparse file that passes the Node binary checks but cannot run.
    #[cfg(unix)]
    fn write_unrunnable_node_binary(path: &Path) {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let mut file = fs::File::create(path).unwrap();
        let header = if cfg!(windows) { b"MZ\0\0" } else { b"\x7fELF" };
        file.write_all(header).unwrap();
        file.set_len(16 * 1024 * 1024).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn recorded_version_of_an_unchanged_node_binary_replaces_the_probe() {
        let bin = tempdir().unwrap();
        write_unrunnable_node_binary(&bin.path().join("node"));
        let path = bin.path().as_os_str().to_os_string();
        let observed = ObservedNodeVersion::new(
            probe_node_fingerprint_on_path(bin.path(), &path).unwrap(),
            "20.11.0",
        );
        let probing = DependencyEnginePolicy::new(
            bin.path().to_path_buf(),
            path.clone(),
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        );
        assert!(
            probing
                .check_node_requirement(">=20 <21", "test".to_string())
                .is_err(),
            "the unrunnable binary must not satisfy the engine when probed"
        );

        let reusing = DependencyEnginePolicy::new(
            bin.path().to_path_buf(),
            path,
            ResolvedEngineStrict::explicit(true, EngineStrictSource::PackageJson),
            true,
        )
        .with_node_versions(NodeVersionReuse::recorded(Some(observed)));

        assert!(
            reusing
                .check_node_requirement(">=20 <21", "test".to_string())
                .is_ok()
        );
        assert_eq!(reusing.constrained_freshness_key(), "1:20.11.0");
    }

    #[test]
    fn workspace_yaml_patch_guard_accepts_migrated_canonical_patch_copy_and_rejects_unmigrated() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("vendor-patches")).unwrap();
        fs::create_dir_all(dir.path().join("patches")).unwrap();
        let patch_bytes = b"--- a/index.js\n+++ b/index.js\n";
        fs::write(
            dir.path().join("vendor-patches/ms-custom.patch"),
            patch_bytes,
        )
        .unwrap();
        fs::write(dir.path().join("patches/ms@2.1.3.patch"), patch_bytes).unwrap();
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "patchedDependencies:\n  ms@2.1.3: ./vendor-patches/ms-custom.patch\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("package.json"),
            serde_json::json!({
                "name": "app",
                "version": "1.0.0",
                "lpm": {
                    "patchedDependencies": {
                        "ms@2.1.3": {
                            "path": "patches/ms@2.1.3.patch",
                            "integrity": "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(dir.path(), &mut pkg)
            .unwrap();
        assert!(
            unhonored_workspace_yaml_patches(dir.path(), &pkg).is_none(),
            "byte-identical migrated patch copy must satisfy the pnpm-workspace.yaml patch guard"
        );
        assert!(
            !filter_manifest_compat_issues(dir.path(), &pkg)
                .iter()
                .any(|issue| issue.code == "pnpm_patches_drift"),
            "byte-identical migrated patch copy must suppress misleading pnpm_patches_drift warning"
        );

        // Drift in the YAML patch must fail closed and keep the drift warning.
        fs::write(
            dir.path().join("vendor-patches/ms-custom.patch"),
            b"--- a/index.js\n+++ b/index.js\n+drift\n",
        )
        .unwrap();
        assert_eq!(
            unhonored_workspace_yaml_patches(dir.path(), &pkg),
            Some(vec!["ms@2.1.3".to_string()])
        );
        assert!(
            filter_manifest_compat_issues(dir.path(), &pkg)
                .iter()
                .any(|issue| issue.code == "pnpm_patches_drift"),
            "drifted patch content must still emit pnpm_patches_drift"
        );
    }

    #[test]
    fn workspace_yaml_patch_comparison_rejects_traversal_absolute_and_symlink_paths() {
        let outside = tempdir().unwrap();
        let project = tempdir().unwrap();
        let patch_bytes = b"--- a/index.js\n+++ b/index.js\n";
        let outside_patch = outside.path().join("outside.patch");
        fs::write(&outside_patch, patch_bytes).unwrap();
        fs::create_dir_all(project.path().join("patches")).unwrap();
        fs::write(project.path().join("patches/ms@2.1.3.patch"), patch_bytes).unwrap();

        let make_pkg = |yaml_path: &str| {
            fs::write(
                project.path().join("pnpm-workspace.yaml"),
                format!("patchedDependencies:\n  ms@2.1.3: {yaml_path:?}\n"),
            )
            .unwrap();
            fs::write(
                project.path().join("package.json"),
                serde_json::json!({
                    "name": "app",
                    "version": "1.0.0",
                    "lpm": {
                        "patchedDependencies": {
                            "ms@2.1.3": {
                                "path": "patches/ms@2.1.3.patch",
                                "integrity": "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                            }
                        }
                    }
                })
                .to_string(),
            )
            .unwrap();
            let mut pkg =
                lpm_workspace::read_package_json(&project.path().join("package.json")).unwrap();
            lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(
                project.path(),
                &mut pkg,
            )
            .unwrap();
            pkg
        };

        // 1. Absolute path to byte-identical outside file must be rejected.
        let abs_pkg = make_pkg(&outside_patch.to_string_lossy());
        assert_eq!(
            unhonored_workspace_yaml_patches(project.path(), &abs_pkg),
            Some(vec!["ms@2.1.3".to_string()])
        );

        // 2. Parent traversal to byte-identical file must be rejected.
        let traversal_pkg = make_pkg("../outside.patch");
        assert_eq!(
            unhonored_workspace_yaml_patches(project.path(), &traversal_pkg),
            Some(vec!["ms@2.1.3".to_string()])
        );

        // 3. Symlink inside the project to a byte-identical file must be rejected.
        #[cfg(unix)]
        {
            let link_path = project.path().join("patches/linked.patch");
            std::os::unix::fs::symlink(project.path().join("patches/ms@2.1.3.patch"), &link_path)
                .unwrap();
            let symlink_pkg = make_pkg("patches/linked.patch");
            assert_eq!(
                unhonored_workspace_yaml_patches(project.path(), &symlink_pkg),
                Some(vec!["ms@2.1.3".to_string()])
            );
        }

        // 4. Device file (`/dev/zero`) and in-project FIFO must fail immediately
        //    without hanging or OOMing.
        #[cfg(unix)]
        {
            let dev_zero_pkg = make_pkg("/dev/zero");
            assert_eq!(
                unhonored_workspace_yaml_patches(project.path(), &dev_zero_pkg),
                Some(vec!["ms@2.1.3".to_string()])
            );

            let fifo_path = project.path().join("patches/pipe.patch");
            if std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .is_ok_and(|status| status.success())
            {
                let fifo_pkg = make_pkg("patches/pipe.patch");
                assert_eq!(
                    unhonored_workspace_yaml_patches(project.path(), &fifo_pkg),
                    Some(vec!["ms@2.1.3".to_string()])
                );
            }
        }
    }

    #[test]
    fn lockfile_node_engine_detection_handles_compact_toml_spacing() {
        assert!(lockfile_has_dependency_node_engines(
            "[[package]]\nname = \"a\"\nnode-engine = \">=20\"\n"
        ));
        assert!(lockfile_has_dependency_node_engines(
            "[[package]]\nname=\"a\"\nnode-engine=\">=20\"\n"
        ));
        assert!(!lockfile_has_dependency_node_engines(
            "# node-engine = \">=20\"\n[[package]]\nname = \"a\"\n"
        ));
    }

    #[test]
    fn preloaded_context_propagates_malformed_package_json_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{ invalid json").unwrap();

        let context = PreloadedProjectContext {
            package_content: Some(Some("{ invalid json")),
            package: PreloadedPackage::Unprobed,
            workspace_root: Some(None),
            lpm_json_runtime_specs: Some((None, None)),
        };
        let err =
            resolve_execution_node_engine_requirements_with_context(dir.path(), false, &context)
                .err()
                .expect("malformed package.json must still fail engine check");
        assert!(
            err.to_string().contains("could not read package.json"),
            "unexpected error: {err}"
        );
    }
}
