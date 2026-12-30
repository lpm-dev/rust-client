use super::trust::TrustReason;
use crate::install_ui;
use crate::script_policy_config::ScriptPolicy;
use lpm_security::{EXECUTED_INSTALL_PHASES, SecurityPolicy};
use lpm_store::{V2BaselineIndex, find_installed_package_baseline_indexed};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::Path;

pub(super) const BUILD_MARKER: &str = ".lpm-built";

pub(super) fn package_baseline_dir_indexed(
    index: &V2BaselineIndex,
    lpm_root: &lpm_common::LpmRoot,
    name: &str,
    version: &str,
) -> Option<std::path::PathBuf> {
    find_installed_package_baseline_indexed(index, lpm_root, name, version).map(|b| b.package_dir)
}

enum ParsedScriptsField {
    NotAnObject,
    NonStringPhase(&'static str),
    Phases(HashMap<String, String>),
}

struct ScriptsFieldValue(ParsedScriptsField);

impl<'de> serde::Deserialize<'de> for ScriptsFieldValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OptionalScriptString(Option<String>);

        impl<'de> serde::Deserialize<'de> for OptionalScriptString {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct ValueVisitor;

                impl<'de> serde::de::Visitor<'de> for ValueVisitor {
                    type Value = OptionalScriptString;

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("any JSON value")
                    }

                    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(Some(v.to_owned())))
                    }

                    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(Some(v)))
                    }

                    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_unit<E>(self) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_none<E>(self) -> Result<Self::Value, E> {
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                        Ok(OptionalScriptString(None))
                    }

                    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::MapAccess<'de>,
                    {
                        while map
                            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                            .is_some()
                        {}
                        Ok(OptionalScriptString(None))
                    }
                }

                deserializer.deserialize_any(ValueVisitor)
            }
        }

        struct ScriptsVisitor;

        impl<'de> serde::de::Visitor<'de> for ScriptsVisitor {
            type Value = ScriptsFieldValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a scripts object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut seen: [Option<Option<String>>; 3] = [None, None, None];
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if let Some(slot) = EXECUTED_INSTALL_PHASES
                        .iter()
                        .position(|phase| *phase == key.as_ref())
                    {
                        let value = map.next_value::<OptionalScriptString>()?;
                        seen[slot] = Some(value.0);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                let mut phases = HashMap::new();
                for (phase, value) in EXECUTED_INSTALL_PHASES.iter().zip(seen) {
                    if let Some(value) = value {
                        let Some(cmd) = value else {
                            return Ok(ScriptsFieldValue(ParsedScriptsField::NonStringPhase(
                                phase,
                            )));
                        };
                        if !cmd.is_empty() {
                            phases.insert((*phase).to_string(), cmd);
                        }
                    }
                }
                Ok(ScriptsFieldValue(ParsedScriptsField::Phases(phases)))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ScriptsFieldValue(ParsedScriptsField::NotAnObject))
            }
        }

        deserializer.deserialize_any(ScriptsVisitor)
    }
}

struct OptionalBoolField(Option<bool>);

impl<'de> serde::Deserialize<'de> for OptionalBoolField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BoolVisitor;

        impl<'de> serde::de::Visitor<'de> for BoolVisitor {
            type Value = OptionalBoolField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(Some(v)))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OptionalBoolField(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptionalBoolField(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptionalBoolField(None))
            }
        }

        deserializer.deserialize_any(BoolVisitor)
    }
}

struct LifecycleScriptsManifest {
    scripts: Option<ParsedScriptsField>,
    gypfile: Option<bool>,
}

impl<'de> serde::Deserialize<'de> for LifecycleScriptsManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> serde::de::Visitor<'de> for ManifestVisitor {
            type Value = LifecycleScriptsManifest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut scripts = None;
                let mut gypfile = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match key.as_ref() {
                        // Last-wins matches JSON.parse / serde_json::Map, and
                        // keeps explicit `"scripts": null` as `Some(NotAnObject)`.
                        "scripts" => scripts = Some(map.next_value::<ScriptsFieldValue>()?.0),
                        "gypfile" => gypfile = map.next_value::<OptionalBoolField>()?.0,
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(LifecycleScriptsManifest { scripts, gypfile })
            }
        }

        deserializer.deserialize_map(ManifestVisitor)
    }
}

/// The install-time scripts of the package whose manifest is at
/// `pkg_json_path`, as they run: those it names, and the native build it
/// gets without naming one (see
/// [`lpm_security::native_build::implied_install_script`]).
pub(super) fn read_lifecycle_scripts(
    pkg_json_path: &Path,
) -> Result<Option<HashMap<String, String>>, lpm_common::LpmError> {
    let (content, _) = lpm_common::read_regular_file_capped_with_metadata(
        pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let content = content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&content);
    if content.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(lpm_common::LpmError::Store(format!(
            "installed manifest {} must contain a JSON object",
            pkg_json_path.display(),
        )));
    }
    let manifest: LifecycleScriptsManifest = serde_json::from_slice(content).map_err(|error| {
        lpm_common::LpmError::Store(format!(
            "installed manifest {} is malformed: {error}",
            pkg_json_path.display()
        ))
    })?;
    let mut lifecycle = match manifest.scripts {
        Some(ParsedScriptsField::NotAnObject) | None => HashMap::new(),
        Some(ParsedScriptsField::NonStringPhase(phase)) => {
            return Err(lpm_common::LpmError::Store(format!(
                "installed manifest {} has a non-string {phase} script",
                pkg_json_path.display()
            )));
        }
        Some(ParsedScriptsField::Phases(phases)) => phases,
    };

    if lpm_security::native_build::scripts_leave_install_to_binding_gyp(
        lifecycle.get("install").map(String::as_str),
        lifecycle.get("preinstall").map(String::as_str),
        manifest.gypfile,
    ) && let Some(package_dir) = pkg_json_path.parent()
        && lpm_security::native_build::has_binding_gyp(package_dir)
    {
        lifecycle.insert(
            "install".to_string(),
            lpm_security::native_build::IMPLIED_INSTALL_SCRIPT.to_string(),
        );
    }

    if lifecycle.is_empty() {
        Ok(None)
    } else {
        Ok(Some(lifecycle))
    }
}

pub(super) struct ScriptablePackage {
    pub(super) instance_id: Option<lpm_common::PackageInstanceId>,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) integrity: Option<String>,
    /// Wrapper-id for non-Registry sources. `None` for Registry deps
    /// (canonical CAS-backed wrapper segment shape `<safe>@<version>`);
    /// `Some(wid)` for Tarball / Directory / Link / Git sources
    /// (segment shape `<safe>+<wid>`). Computed once at construction
    /// from [`lpm_lockfile::Source::source_id`] so the rebuild loop's
    /// per-package wrapper lookup matches the linker's segment exactly.
    ///
    /// Previously, the rebuild loop hardcoded
    /// `<safe>@<version>` for every package, silently falling back to
    /// the store path for any non-Registry dep with lifecycle scripts.
    /// Now the lookup is correct for every source kind.
    pub(super) wrapper_id: Option<String>,
    pub(super) store_path: std::path::PathBuf,
    pub(super) pristine_path: std::path::PathBuf,
    pub(super) source_integrity: String,
    pub(super) graph_key_digest: Option<String>,
    pub(super) scripts: HashMap<String, String>,
    pub(super) is_built: bool,
    pub(super) build_marker_key: Option<String>,
    pub(super) is_trusted: bool,
    /// the specific basis on which
    /// `is_trusted` was decided. Preserved so the dry-run output and
    /// the pre-loop summary can surface WHY a script was trusted
    /// (strict binding vs. scope vs. green-tier auto-approval under
    /// triage). `is_trusted` is a direct read of
    /// [`TrustReason::is_trusted`] — the field pair is kept because
    /// most call sites only care about the boolean and splitting the
    /// read avoids threading [`TrustReason`] through downstream code.
    pub(super) trust_reason: TrustReason,
    /// True when every reachability path to this package instance in the
    /// lockfile traverses `optionalDependencies`.
    pub(super) is_exclusively_optional: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct BuildCacheMetrics {
    pub(super) eligible: usize,
    pub(super) hits: usize,
    pub(super) misses: usize,
    pub(super) bypassed: usize,
    pub(super) local_state_hits: usize,
    pub(super) scripts_avoided: usize,
    pub(super) restored_bytes: u64,
    pub(super) lifecycle_ms_avoided: u64,
    pub(super) preparation_ms: u64,
    pub(super) key_ms: u64,
    pub(super) lookup_ms: u64,
    pub(super) restore_ms: u64,
    pub(super) rematerialize_ms: u64,
    pub(super) publish_ms: u64,
}

impl BuildCacheMetrics {
    pub(super) fn merge(&mut self, other: Self) {
        self.eligible += other.eligible;
        self.hits += other.hits;
        self.misses += other.misses;
        self.bypassed += other.bypassed;
        self.local_state_hits += other.local_state_hits;
        self.scripts_avoided += other.scripts_avoided;
        self.restored_bytes += other.restored_bytes;
        self.lifecycle_ms_avoided += other.lifecycle_ms_avoided;
        self.preparation_ms += other.preparation_ms;
        self.key_ms += other.key_ms;
        self.lookup_ms += other.lookup_ms;
        self.restore_ms += other.restore_ms;
        self.rematerialize_ms += other.rematerialize_ms;
        self.publish_ms += other.publish_ms;
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "eligible": self.eligible,
            "hits": self.hits,
            "misses": self.misses,
            "bypassed": self.bypassed,
            "local_state_hits": self.local_state_hits,
            "scripts_avoided": self.scripts_avoided,
            "restored_bytes": self.restored_bytes,
            "lifecycle_ms_avoided": self.lifecycle_ms_avoided,
            "timings_ms": {
                "preparation": self.preparation_ms,
                "key": self.key_ms,
                "lookup": self.lookup_ms,
                "restore": self.restore_ms,
                "rematerialize": self.rematerialize_ms,
                "publish": self.publish_ms,
            }
        })
    }
}

pub type RebuildPackageIdentity = (
    String,
    String,
    Option<String>,
    Option<lpm_common::PackageInstanceId>,
);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OptionalBuildFailure {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<lpm_common::PackageInstanceId>,
    pub script: String,
    pub reason: String,
}

impl OptionalBuildFailure {
    pub fn warning_message(&self) -> String {
        format!(
            "Optional dependency {}@{} failed during `{}` ({}) and was skipped",
            self.name, self.version, self.script, self.reason
        )
    }

    pub fn structured_warning_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": "optional_dependency_build_failed",
            "package": self.name,
            "version": self.version,
            "phase": self.script,
            "reason": self.reason,
            "message": self.warning_message(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct BuiltPackageSummary {
    pub(super) name: String,
    pub(super) version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) instance_id: Option<lpm_common::PackageInstanceId>,
}

impl BuiltPackageSummary {
    pub(super) fn from_identity(identity: &RebuildPackageIdentity) -> Self {
        Self {
            name: identity.0.clone(),
            version: identity.1.clone(),
            instance_id: identity.3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct SkippedPackage {
    pub(super) name: String,
    pub(super) version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) instance_id: Option<lpm_common::PackageInstanceId>,
    pub(super) reason: &'static str,
}

impl SkippedPackage {
    pub(super) fn for_untrusted(pkg: &ScriptablePackage) -> Self {
        let reason = match pkg.trust_reason {
            TrustReason::BindingDrift => "binding_drift",
            TrustReason::BuildDenied => "build_denied",
            TrustReason::CapabilityNotApproved => "capability_approval_required",
            TrustReason::SuspendedByForceFloor => "suspended_by_security_floor",
            _ => "approval_required",
        };
        Self {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            instance_id: pkg.instance_id,
            reason,
        }
    }

    pub(super) fn already_built(pkg: &ScriptablePackage) -> Self {
        Self {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            instance_id: pkg.instance_id,
            reason: "already_built",
        }
    }
}

/// Structured lifecycle diagnostic warning emitted in `lpm rebuild --json`
/// (`warnings[]`) and rendered concisely in human mode.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct RebuildWarning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) phase: Option<String>,
    pub(super) code: &'static str,
    pub(super) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) posture: Option<&'static str>,
    pub(super) confidence: &'static str,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) remediation: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RebuildRunReport {
    pub covered_packages: Vec<RebuildPackageIdentity>,
    pub built_packages: Vec<RebuildPackageIdentity>,
    pub optional_failures: Vec<OptionalBuildFailure>,
}

impl RebuildRunReport {
    pub fn covered_any_packages(&self) -> bool {
        !self.covered_packages.is_empty()
    }

    pub fn built_any_packages(&self) -> bool {
        !self.built_packages.is_empty()
    }

    pub fn has_optional_failures(&self) -> bool {
        !self.optional_failures.is_empty()
    }
}

pub(super) fn select_named_package_mask(
    package_names: &[&str],
    requests: &[String],
) -> Result<Vec<bool>, lpm_common::LpmError> {
    let mut names: HashMap<&str, Vec<usize>> = HashMap::with_capacity(package_names.len());
    let mut suffixes: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (index, &package_name) in package_names.iter().enumerate() {
        names.entry(package_name).or_default().push(index);
        for (offset, _) in package_name.match_indices('.') {
            suffixes
                .entry(&package_name[offset + 1..])
                .or_default()
                .insert(package_name);
        }
    }
    let mut selected = vec![false; package_names.len()];
    let mut missing = Vec::new();
    let mut seen = HashSet::with_capacity(requests.len());
    for request in requests {
        if !seen.insert(request.as_str()) {
            continue;
        }
        let canonical = if names.contains_key(request.as_str()) {
            request.as_str()
        } else if let Some(matches) = suffixes.get(request.as_str()) {
            if matches.len() != 1 {
                let mut alternatives = matches.iter().copied().collect::<Vec<_>>();
                alternatives.sort_unstable();
                return Err(lpm_common::LpmError::Ambiguous(format!(
                    "{}; use an exact name: {}",
                    lpm_common::sanitize_for_terminal(request),
                    lpm_common::sanitize_for_terminal(&alternatives.join(", ")),
                )));
            }
            matches.iter().next().copied().unwrap_or_default()
        } else {
            missing.push(lpm_common::sanitize_for_terminal(
                &lpm_http::redact_urls_in_text(request),
            ));
            continue;
        };
        if let Some(indices) = names.get(canonical) {
            for &index in indices {
                selected[index] = true;
            }
        }
    }
    if !missing.is_empty() {
        return Err(lpm_common::LpmError::NotFound(format!(
            "requested packages {} have no lifecycle scripts or are not installed; run `lpm install` first, or `lpm query :scripts` to list the packages that have them",
            missing.join(", ")
        )));
    }
    Ok(selected)
}

pub(super) fn select_named_packages<'a>(
    packages: &'a [ScriptablePackage],
    requests: &[String],
) -> Result<Vec<&'a ScriptablePackage>, lpm_common::LpmError> {
    let package_names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    let selected = select_named_package_mask(&package_names, requests)?;
    Ok(packages
        .iter()
        .zip(selected)
        .filter_map(|(package, selected)| selected.then_some(package))
        .collect())
}

/// Whether a run of `selected` gets as far as choosing its sandbox. It
/// does with nothing to build too, when a native build's marker has to be
/// checked against the build's key first.
pub(super) fn run_reaches_the_sandbox(selected: &[&ScriptablePackage], force: bool) -> bool {
    selected.iter().any(|package| {
        force || !package.is_built || super::build_cache::marker_requires_key_validation(package)
    })
}

/// Says what the run itself will stop for and the dry run didn't ask for.
pub(super) fn print_approvals_a_dry_run_left(
    approvals: &[lpm_common::SecurityApprovalRequiredErrorContext],
) {
    for approval in approvals {
        eprintln!();
        install_ui::warn_untrusted(&format!(
            "The run itself needs approval for {}, which a dry run doesn't ask for.",
            approval.requested_scopes.join(", "),
        ));
        if let Some(command) = &approval.suggested_command {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {}",
                install_ui::dim("approve first:"),
                lpm_common::sanitize_terminal_inline(command),
            ));
        }
    }
}

/// `approvals` are what the run itself would stop for and the preview
/// didn't ask for.
pub(super) fn rebuild_dry_run_envelope(
    packages: &[&ScriptablePackage],
    skipped: &[SkippedPackage],
    warnings: &[RebuildWarning],
    approvals: &[lpm_common::SecurityApprovalRequiredErrorContext],
    force_security_floor: bool,
) -> serde_json::Value {
    let mut json = serde_json::json!({
        "success": true,
        "dry_run": true,
        "count": packages.len(),
        "packages": packages.iter().map(|p| {
            serde_json::json!({
                "name": p.name,
                "version": p.version,
                "scripts": p.scripts,
                "trusted": p.is_trusted,
            })
        }).collect::<Vec<_>>(),
        "skipped_count": skipped.len(),
        "skipped": skipped,
        "warnings": warnings,
        "approvals_required": approvals.iter().map(|approval| {
            serde_json::json!({
                "message": approval.message,
                "requested_scopes": approval.requested_scopes,
                "project_root": approval.project_root,
                "suggested_command": approval.suggested_command,
            })
        }).collect::<Vec<_>>(),
    });
    crate::security_floor::attach_security_posture(&mut json, force_security_floor);
    json
}

pub(super) fn rebuild_summary_envelope(
    successes: usize,
    failures: &[PackageFailure],
    built_packages: &[BuiltPackageSummary],
    skipped: &[SkippedPackage],
    warnings: &[RebuildWarning],
    force_security_floor: bool,
    build_cache: &BuildCacheMetrics,
) -> serde_json::Value {
    let mut json = serde_json::json!({
        "success": failures.is_empty(),
        "built": successes,
        "failed": failures.len(),
        "failures": failures,
        "built_packages": built_packages,
        "skipped_count": skipped.len(),
        "skipped": skipped,
        "warnings": warnings,
        "build_cache": build_cache.to_json(),
    });
    crate::security_floor::attach_security_posture(&mut json, force_security_floor);
    json
}

/// Computes the deterministic sorted list of skipped packages for a rebuild
/// invocation (standalone or workspace), distinguishing approval-blocked
/// packages from already-built packages. When `targeted_paths` is `Some`, only
/// packages in that targeted set (from explicit package names or `--query`)
/// are reported as skipped.
pub(super) fn collect_skipped_packages<'a>(
    candidates: impl IntoIterator<Item = (&'a ScriptablePackage, ScriptPolicy)>,
    to_build: &[&ScriptablePackage],
    targeted_paths: Option<&HashSet<&Path>>,
    force: bool,
    all: bool,
    specific_packages_empty: bool,
) -> Vec<SkippedPackage> {
    let building_paths: HashSet<&Path> = to_build.iter().map(|p| p.store_path.as_path()).collect();
    let mut seen_paths: HashSet<&Path> = HashSet::new();
    let mut skipped = Vec::new();
    for (pkg, effective_policy) in candidates {
        if let Some(targets) = targeted_paths
            && !targets.contains(pkg.store_path.as_path())
        {
            continue;
        }
        if building_paths.contains(pkg.store_path.as_path())
            || !seen_paths.insert(pkg.store_path.as_path())
        {
            continue;
        }
        let trusted_or_allowed = pkg.is_trusted
            || (effective_policy == ScriptPolicy::Allow
                && pkg.trust_reason != TrustReason::BuildDenied);
        if pkg.is_built && !force {
            skipped.push(SkippedPackage::already_built(pkg));
        } else if (!trusted_or_allowed && !all && specific_packages_empty)
            || pkg.trust_reason == TrustReason::BuildDenied
        {
            skipped.push(SkippedPackage::for_untrusted(pkg));
        }
    }
    sort_and_dedup_skipped(&mut skipped);
    skipped
}

pub(super) fn sort_and_dedup_skipped(skipped: &mut Vec<SkippedPackage>) {
    skipped.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.instance_id.cmp(&b.instance_id))
            .then_with(|| a.reason.cmp(b.reason))
    });
    skipped.dedup();
}

pub(super) fn rebuild_package_label(pkg: &ScriptablePackage) -> String {
    format!(
        "{}@{}",
        lpm_common::sanitize_terminal_inline(&pkg.name),
        lpm_common::sanitize_terminal_inline(&pkg.version)
    )
}

pub(super) fn rebuild_package_failure_message(
    pkg: &ScriptablePackage,
    error: &impl std::fmt::Display,
) -> String {
    let error = error.to_string();
    format!(
        "{} failed: {}",
        rebuild_package_label(pkg),
        lpm_common::sanitize_terminal_inline(&error)
    )
}

/// A package whose build failed, as the summary names it.
#[derive(Debug, serde::Serialize)]
pub(super) struct PackageFailure {
    name: String,
    version: String,
    /// The lifecycle script that failed. `None` for a build that stopped
    /// before its scripts began or after they ended.
    script: Option<&'static str>,
    reason: String,
    /// What the user can do about it, where LPM knows.
    hints: Vec<String>,
}

impl PackageFailure {
    /// A package whose build a stop of the whole run ended. The run
    /// reports the stop itself, so this one is said nowhere else.
    pub(super) fn interrupted(pkg: &ScriptablePackage) -> Self {
        Self {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            script: None,
            reason: "interrupted".to_string(),
            hints: Vec::new(),
        }
    }
}

/// Where a run says that a package failed: a row under the package's
/// label, or, beside a JSON summary, one line on stderr.
pub(super) struct FailureOutput {
    pub(super) json: bool,
    pub(super) label_width: usize,
}

impl FailureOutput {
    /// A build that failed outside its scripts.
    pub(super) fn package(
        &self,
        pkg: &ScriptablePackage,
        reason: &impl std::fmt::Display,
    ) -> PackageFailure {
        let reason = reason.to_string();
        if self.json {
            install_ui::failed_untrusted(&rebuild_package_failure_message(pkg, &reason));
        } else {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {}  {}",
                install_ui::red("✗"),
                self.label(pkg),
                lpm_common::sanitize_terminal_inline(&reason),
            ));
        }
        PackageFailure {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            script: None,
            reason,
            hints: Vec::new(),
        }
    }

    /// A lifecycle script that failed, with what may help.
    pub(super) fn script(
        &self,
        pkg: &ScriptablePackage,
        phase: &'static str,
        reason: &str,
        hints: Vec<String>,
    ) -> PackageFailure {
        if self.json {
            // A caller that prints no summary has only this line, so it
            // carries what may help as well.
            let mut line = format!("{} {phase} failed: {reason}", rebuild_package_label(pkg));
            for hint in &hints {
                line.push_str(" (");
                line.push_str(hint);
                line.push(')');
            }
            install_ui::failed_untrusted(&line);
        } else {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  {} {}  {} failed: {}",
                install_ui::red("✗"),
                self.label(pkg),
                install_ui::dim(phase),
                lpm_common::sanitize_terminal_inline(reason),
            ));
            for hint in &hints {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "    {}",
                    install_ui::dim(hint),
                ));
            }
        }
        PackageFailure {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            script: Some(phase),
            reason: reason.to_string(),
            hints,
        }
    }

    fn label(&self, pkg: &ScriptablePackage) -> String {
        format!(
            "{:<width$}",
            rebuild_package_label(pkg),
            width = self.label_width
        )
    }
}

/// How to run a failed build again, for what the failure says.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BuildRetry<'a> {
    /// A standalone rebuild runs the package's scripts again with
    /// `lpm rebuild <name>`, shown as a command to paste into a shell: the
    /// name is quoted where a shell would split or expand it, and follows
    /// `--` where it would read as an option.
    Rebuild(&'a str),
    /// An install's own build runs again with the command that started it:
    /// a failed install isn't recorded as up to date, so the next one builds
    /// again.
    Command,
}

#[cfg(target_os = "macos")]
impl<'a> BuildRetry<'a> {
    /// The retry for a failed build of `name`. Only a standalone rebuild
    /// checks provenance against the lockfile; an install checked it while
    /// fetching.
    pub(super) fn after(provenance_check: super::ProvenanceCheck, name: &'a str) -> Self {
        match provenance_check {
            super::ProvenanceCheck::Lockfile => Self::Rebuild(name),
            super::ProvenanceCheck::CheckedByInstall => Self::Command,
        }
    }
}

#[cfg(target_os = "macos")]
impl std::fmt::Display for BuildRetry<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Rebuild(name) => {
                let quoted = shlex::try_quote(name).unwrap_or(std::borrow::Cow::Borrowed(name));
                let separator = if name.starts_with('-') { "-- " } else { "" };
                write!(formatter, "`lpm rebuild {separator}{quoted}`")
            }
            Self::Command => formatter.write_str("the command again"),
        }
    }
}

pub(super) fn scripts_word(count: usize) -> &'static str {
    if count == 1 { "script" } else { "scripts" }
}

pub(super) fn count_untrusted_unbuilt(scriptable: &[ScriptablePackage], force: bool) -> usize {
    scriptable
        .iter()
        .filter(|p| force || !p.is_built)
        .filter(|p| !p.is_trusted)
        .count()
}

/// Pure selection step for `lpm rebuild`'s default-branch `to_build` set.
///
/// Keeps the policy-aware widening rule outside `rebuild::run`'s I/O
/// path and makes the trust split explicit: `evaluate_trust` handles
/// manifest bindings, scope trust, and triage tiers, while this helper
/// applies the command-level `allow` / `--all` selection semantics.
///
/// Branching rules (+ existing behavior):
///
/// - `all = true` → widen to every scriptable package regardless of
///   trust or policy. `--all` is the explicit escape
///   hatch and keeps that contract.
/// - `effective_policy == ScriptPolicy::Allow` → widen to every
///   scriptable package regardless of `is_trusted`. Allow runs
///   every lifecycle script without the triage gate; the
///   selection step is where that semantic lives.
/// - Else (`Deny` or `Triage` without `--all`) → filter to
///   `is_trusted` only. Under `Triage`, `is_trusted` already
///   reflects the green-tier promotion — so triage widens
///   to greens-plus-strict-plus-scope automatically via the
///   `is_trusted` computation, NOT via this helper. The
///   green-only widening stays gated at [`evaluate_trust`].
///
/// Does NOT apply the `rebuild` / already-built filter — that stays
/// at the call site because it composes with both the specific-
/// package path and this default-branch widening; keeping it
/// separate preserves the existing call shape for `specific_packages`
/// (which warns on missing names, a side effect we don't want
/// leaking into this pure function).
pub(super) fn widen_to_build_by_policy(
    scriptable: &[ScriptablePackage],
    all: bool,
    effective_policy: ScriptPolicy,
) -> Vec<&ScriptablePackage> {
    if all || effective_policy == ScriptPolicy::Allow {
        scriptable
            .iter()
            .filter(|p| p.trust_reason != TrustReason::BuildDenied)
            .collect()
    } else {
        scriptable.iter().filter(|p| p.is_trusted).collect()
    }
}

#[cfg(test)]
pub(super) fn toposort_packages<'a>(
    packages: Vec<&'a ScriptablePackage>,
    lockfile: &lpm_lockfile::Lockfile,
) -> Vec<&'a ScriptablePackage> {
    package_build_layers(packages, lockfile)
        .into_iter()
        .flatten()
        .collect()
}

pub(super) fn package_build_layers<'a>(
    packages: Vec<&'a ScriptablePackage>,
    lockfile: &lpm_lockfile::Lockfile,
) -> Vec<Vec<&'a ScriptablePackage>> {
    if packages.is_empty() {
        return Vec::new();
    }
    if packages.len() <= 1 {
        return vec![packages];
    }

    // Retain ALL physical copies per instance ID so multi-location flat-hoisted
    // copies all participate in topological dependency ordering.
    let mut selected_by_instance: HashMap<lpm_common::PackageInstanceId, Vec<usize>> =
        HashMap::new();
    for (index, package) in packages.iter().enumerate() {
        if let Some(id) = package.instance_id {
            selected_by_instance.entry(id).or_default().push(index);
        }
    }
    let locked_by_instance = lockfile
        .packages
        .iter()
        .filter_map(|package| package.instance_id.map(|id| (id, package)))
        .collect::<HashMap<_, _>>();
    let mut selected_legacy = HashMap::<_, Vec<usize>>::new();
    for (index, package) in packages
        .iter()
        .enumerate()
        .filter(|(_, p)| p.instance_id.is_none())
    {
        selected_legacy
            .entry((package.name.as_str(), package.version.as_str()))
            .or_default()
            .push(index);
    }
    let mut locked_legacy = HashMap::<_, Vec<usize>>::new();
    for (index, package) in lockfile
        .packages
        .iter()
        .enumerate()
        .filter(|(_, p)| p.instance_id.is_none())
    {
        locked_legacy
            .entry((package.name.as_str(), package.version.as_str()))
            .or_default()
            .push(index);
    }
    let mut in_degree = vec![0_usize; packages.len()];
    let mut dependents = vec![Vec::<usize>::new(); packages.len()];
    let mut edges = HashSet::new();

    // Memoize selected packages reachable through non-selected intermediate
    // nodes using reverse-BFS from each selected package over the non-selected
    // subgraph. Every non-selected node is visited at most once per selected
    // dependency instead of re-traversing shared transitive tails per consumer.
    let mut non_selected_reverse_instance: HashMap<
        lpm_common::PackageInstanceId,
        Vec<lpm_common::PackageInstanceId>,
    > = HashMap::new();
    let mut selected_consumers_by_target_instance: HashMap<
        lpm_common::PackageInstanceId,
        Vec<usize>,
    > = HashMap::new();
    if !selected_by_instance.is_empty() {
        for (&source_id, locked) in &locked_by_instance {
            let source_selected = selected_by_instance.get(&source_id);
            for target_id in locked
                .dependency_targets
                .values()
                .chain(locked.peer_targets.values())
                .copied()
            {
                if let Some(consumer_indices) = source_selected {
                    selected_consumers_by_target_instance
                        .entry(target_id)
                        .or_default()
                        .extend(consumer_indices.iter().copied());
                } else {
                    non_selected_reverse_instance
                        .entry(target_id)
                        .or_default()
                        .push(source_id);
                }
            }
        }

        let mut visited_non_selected = HashSet::new();
        let mut stack = Vec::new();
        for (&dep_id, dependency_indices) in &selected_by_instance {
            if let Some(direct_consumers) = selected_consumers_by_target_instance.get(&dep_id) {
                for &dependency_index in dependency_indices {
                    for &consumer_index in direct_consumers {
                        if dependency_index != consumer_index
                            && edges.insert((dependency_index, consumer_index))
                        {
                            in_degree[consumer_index] += 1;
                            dependents[dependency_index].push(consumer_index);
                        }
                    }
                }
            }
            let Some(non_selected_parents) = non_selected_reverse_instance.get(&dep_id) else {
                continue;
            };
            visited_non_selected.clear();
            stack.clear();
            stack.extend(non_selected_parents.iter().copied());
            while let Some(intermediate_id) = stack.pop() {
                if !visited_non_selected.insert(intermediate_id) {
                    continue;
                }
                if let Some(consumers) = selected_consumers_by_target_instance.get(&intermediate_id)
                {
                    for &dependency_index in dependency_indices {
                        for &consumer_index in consumers {
                            if dependency_index != consumer_index
                                && edges.insert((dependency_index, consumer_index))
                            {
                                in_degree[consumer_index] += 1;
                                dependents[dependency_index].push(consumer_index);
                            }
                        }
                    }
                }
                if let Some(parents) = non_selected_reverse_instance.get(&intermediate_id) {
                    stack.extend(parents.iter().copied());
                }
            }
        }
    }

    // Order any nested package directory strictly BEFORE any outer package
    // directory that contains it in O(N * depth) so parallel rebuild layers
    // never race pristine restoration on an outer directory while a nested
    // script runs.
    let mut indices_by_dir: HashMap<&Path, Vec<usize>> = HashMap::with_capacity(packages.len());
    for (idx, package) in packages.iter().enumerate() {
        indices_by_dir
            .entry(package.store_path.as_path())
            .or_default()
            .push(idx);
    }
    for (inner_idx, inner_pkg) in packages.iter().enumerate() {
        for ancestor in inner_pkg.store_path.ancestors().skip(1) {
            if let Some(outer_indices) = indices_by_dir.get(ancestor) {
                for &outer_idx in outer_indices {
                    if inner_idx != outer_idx && edges.insert((inner_idx, outer_idx)) {
                        in_degree[outer_idx] += 1;
                        dependents[inner_idx].push(outer_idx);
                    }
                }
            }
        }
    }

    if !selected_legacy.is_empty() {
        let mut legacy_selected_indices_by_locked: HashMap<usize, Vec<usize>> = HashMap::new();
        for (consumer_index, package) in packages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.instance_id.is_none())
        {
            for locked_idx in locked_legacy
                .get(&(package.name.as_str(), package.version.as_str()))
                .into_iter()
                .flatten()
                .copied()
                .filter(|&index| lockfile.packages[index].integrity == package.integrity)
            {
                legacy_selected_indices_by_locked
                    .entry(locked_idx)
                    .or_default()
                    .push(consumer_index);
            }
        }

        let mut non_selected_reverse_legacy: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut selected_consumers_by_target_locked: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut selected_consumers_by_target_selected: HashMap<usize, Vec<usize>> = HashMap::new();
        for (locked_idx, locked) in lockfile
            .packages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.instance_id.is_none())
        {
            let source_consumers = legacy_selected_indices_by_locked.get(&locked_idx);
            for dependency in locked.dependencies.iter().chain(&locked.peers) {
                let Some((local_name, version)) = dependency.rsplit_once('@') else {
                    continue;
                };
                let target_name = locked
                    .alias_dependencies
                    .iter()
                    .find(|alias| alias[0] == local_name)
                    .map_or(local_name, |alias| alias[1].as_str());
                if let Some(selected_targets) = selected_legacy.get(&(target_name, version)) {
                    if let Some(consumers) = source_consumers {
                        for &dep_index in selected_targets {
                            selected_consumers_by_target_selected
                                .entry(dep_index)
                                .or_default()
                                .extend(consumers.iter().copied());
                        }
                    } else {
                        for &dep_index in selected_targets {
                            non_selected_reverse_legacy
                                .entry(usize::MAX - dep_index)
                                .or_default()
                                .push(locked_idx);
                        }
                    }
                } else if let Some(target_locked_indices) =
                    locked_legacy.get(&(target_name, version))
                {
                    if let Some(consumers) = source_consumers {
                        for &target_locked in target_locked_indices {
                            selected_consumers_by_target_locked
                                .entry(target_locked)
                                .or_default()
                                .extend(consumers.iter().copied());
                        }
                    } else {
                        for &target_locked in target_locked_indices {
                            non_selected_reverse_legacy
                                .entry(target_locked)
                                .or_default()
                                .push(locked_idx);
                        }
                    }
                }
            }
        }

        let mut visited_non_selected = HashSet::new();
        let mut stack = Vec::new();
        for dependency_index in packages
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| p.instance_id.is_none().then_some(idx))
        {
            if let Some(direct_consumers) =
                selected_consumers_by_target_selected.get(&dependency_index)
            {
                for &consumer_index in direct_consumers {
                    if dependency_index != consumer_index
                        && edges.insert((dependency_index, consumer_index))
                    {
                        in_degree[consumer_index] += 1;
                        dependents[dependency_index].push(consumer_index);
                    }
                }
            }
            let Some(non_selected_parents) =
                non_selected_reverse_legacy.get(&(usize::MAX - dependency_index))
            else {
                continue;
            };
            visited_non_selected.clear();
            stack.clear();
            stack.extend(non_selected_parents.iter().copied());
            while let Some(intermediate_idx) = stack.pop() {
                if !visited_non_selected.insert(intermediate_idx) {
                    continue;
                }
                if let Some(consumers) = selected_consumers_by_target_locked.get(&intermediate_idx)
                {
                    for &consumer_index in consumers {
                        if dependency_index != consumer_index
                            && edges.insert((dependency_index, consumer_index))
                        {
                            in_degree[consumer_index] += 1;
                            dependents[dependency_index].push(consumer_index);
                        }
                    }
                }
                if let Some(parents) = non_selected_reverse_legacy.get(&intermediate_idx) {
                    stack.extend(parents.iter().copied());
                }
            }
        }
    }

    let queue_key = |index: usize| {
        let package = packages[index];
        (
            package.name.as_str(),
            package.version.as_str(),
            package.instance_id,
            package.store_path.as_path(),
            index,
        )
    };
    let mut queue = BinaryHeap::new();
    for (index, degree) in in_degree.iter().enumerate() {
        if *degree == 0 {
            queue.push(Reverse(queue_key(index)));
        }
    }
    let mut layers = Vec::new();
    let mut emitted = vec![false; packages.len()];
    while !queue.is_empty() {
        let mut layer = Vec::with_capacity(queue.len());
        while let Some(Reverse((_, _, _, _, index))) = queue.pop() {
            emitted[index] = true;
            layer.push(index);
        }
        for &index in &layer {
            for &dependent in &dependents[index] {
                in_degree[dependent] -= 1;
                if in_degree[dependent] == 0 {
                    queue.push(Reverse(queue_key(dependent)));
                }
            }
        }
        layers.push(layer);
    }

    let mut cyclic = (0..packages.len())
        .filter(|&index| !emitted[index])
        .collect::<Vec<_>>();
    cyclic.sort_unstable_by_key(|&index| queue_key(index));
    layers.extend(cyclic.into_iter().map(|index| vec![index]));
    layers
        .into_iter()
        .map(|layer| layer.into_iter().map(|index| packages[index]).collect())
        .collect()
}

/// Warn if any entries in `trustedDependencies` don't actually have lifecycle scripts.
///
/// `policy.trusted_dependencies` is now a `TrustedDependencies`
/// enum (Legacy | Rich). The iter() method yields `(name, optional binding)`
/// tuples; we only care about the name for the staleness check.
pub(super) fn warn_stale_trusted_deps(
    policy: &SecurityPolicy,
    scriptable_packages: &[ScriptablePackage],
) {
    let scriptable_names: HashSet<&str> = scriptable_packages
        .iter()
        .map(|p| p.name.as_str())
        .collect();

    let mut stale: Vec<String> = policy
        .trusted_dependencies
        .iter()
        .filter_map(|(name, _binding)| {
            if scriptable_names.contains(name.as_str()) {
                None
            } else {
                Some(name)
            }
        })
        .collect();

    if !stale.is_empty() {
        stale.sort();
        install_ui::warn_untrusted(&format!(
            "Stale trustedDependencies (no lifecycle scripts): {}",
            stale.join(", ")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_lifecycle_scripts_treats_non_object_scripts_as_empty_and_uses_last_duplicate_key() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("package.json");

        std::fs::write(&pkg, r#"{"name":"a","scripts":null}"#).unwrap();
        assert_eq!(read_lifecycle_scripts(&pkg).unwrap(), None);

        std::fs::write(&pkg, r#"{"name":"a","scripts":["index.js"]}"#).unwrap();
        assert_eq!(read_lifecycle_scripts(&pkg).unwrap(), None);

        std::fs::write(&pkg, "[]").unwrap();
        assert!(read_lifecycle_scripts(&pkg).is_err());

        std::fs::write(
            &pkg,
            r#"{"name":"a","scripts":{"postinstall":"echo first"},"scripts":{"postinstall":"echo second"}}"#,
        )
        .unwrap();
        let scripts = read_lifecycle_scripts(&pkg).unwrap().unwrap();
        assert_eq!(
            scripts.get("postinstall").map(String::as_str),
            Some("echo second")
        );

        std::fs::write(dir.path().join("binding.gyp"), "{}").unwrap();
        std::fs::write(&pkg, r#"{"name":"a","scripts":{"install":""}}"#).unwrap();
        let implied = read_lifecycle_scripts(&pkg).unwrap().unwrap();
        assert_eq!(
            implied.get("install").map(String::as_str),
            Some(lpm_security::native_build::IMPLIED_INSTALL_SCRIPT)
        );

        std::fs::write(
            &pkg,
            r#"{"name":"a","scripts":{"build":123,"postinstall":["not-a-string"]}}"#,
        )
        .unwrap();
        let err = read_lifecycle_scripts(&pkg)
            .expect_err("non-string lifecycle script must still be rejected");
        assert!(err.to_string().contains("non-string postinstall script"));

        // Non-lifecycle non-string scripts do not fail lifecycle parsing.
        std::fs::write(
            &pkg,
            r#"{"name":"a","scripts":{"build":123,"postinstall":"echo ok"}}"#,
        )
        .unwrap();
        let parsed = read_lifecycle_scripts(&pkg).unwrap().unwrap();
        assert_eq!(
            parsed.get("postinstall").map(String::as_str),
            Some("echo ok")
        );
    }

    #[test]
    fn package_build_layers_orders_consumers_across_shared_non_selected_cycles() {
        let id_consumer_a =
            lpm_common::PackageInstanceId::derive("consumer-a", "1.0.0", "registry", "a");
        let id_consumer_b =
            lpm_common::PackageInstanceId::derive("consumer-b", "1.0.0", "registry", "b");
        let id_mid_1 = lpm_common::PackageInstanceId::derive("mid1", "1.0.0", "registry", "mid1");
        let id_mid_2 = lpm_common::PackageInstanceId::derive("mid2", "1.0.0", "registry", "mid2");
        let id_dep = lpm_common::PackageInstanceId::derive("dep", "1.0.0", "registry", "dep");

        let mut lockfile = lpm_lockfile::Lockfile::new();
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(id_consumer_a),
            dependency_targets: std::collections::BTreeMap::from([("mid1".into(), id_mid_1)]),
            name: "consumer-a".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(id_consumer_b),
            dependency_targets: std::collections::BTreeMap::from([("mid2".into(), id_mid_2)]),
            name: "consumer-b".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });
        // Non-selected cycle mid1 <-> mid2 -> dep
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(id_mid_1),
            dependency_targets: std::collections::BTreeMap::from([("mid2".into(), id_mid_2)]),
            name: "mid1".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(id_mid_2),
            dependency_targets: std::collections::BTreeMap::from([
                ("mid1".into(), id_mid_1),
                ("dep".into(), id_dep),
            ]),
            name: "mid2".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });
        lockfile.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(id_dep),
            name: "dep".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });

        let make_pkg = |name: &str, id: lpm_common::PackageInstanceId| ScriptablePackage {
            instance_id: Some(id),
            name: name.into(),
            version: "1.0.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: std::path::PathBuf::from(name),
            pristine_path: std::path::PathBuf::from(name),
            source_integrity: "sha512-x".into(),
            graph_key_digest: None,
            scripts: HashMap::from([("postinstall".into(), "echo ok".into())]),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        };
        let a = make_pkg("consumer-a", id_consumer_a);
        let b = make_pkg("consumer-b", id_consumer_b);
        let dep = make_pkg("dep", id_dep);

        let layers = package_build_layers(vec![&a, &b, &dep], &lockfile);
        assert_eq!(layers.len(), 2);
        assert_eq!(
            layers[0]
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["dep"]
        );
        assert_eq!(
            layers[1]
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["consumer-a", "consumer-b"]
        );
    }

    #[test]
    fn package_build_layers_retains_all_multi_location_copies_and_orders_nested_before_outer() {
        use lpm_common::PackageInstanceId;
        use lpm_lockfile::{LockedPackage, Lockfile};

        let id_outer = PackageInstanceId::derive("outer", "1.0.0", "reg", "sha512-outer");
        let id_other = PackageInstanceId::derive("other", "1.0.0", "reg", "sha512-other");
        let id_shared = PackageInstanceId::derive("shared", "1.0.0", "reg", "sha512-shared");

        let mut lockfile = Lockfile::new();
        lockfile.packages.push(LockedPackage {
            name: "outer".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_outer),
            dependency_targets: std::collections::BTreeMap::from([("shared".into(), id_shared)]),
            ..LockedPackage::default()
        });
        lockfile.packages.push(LockedPackage {
            name: "other".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_other),
            dependency_targets: std::collections::BTreeMap::from([("shared".into(), id_shared)]),
            ..LockedPackage::default()
        });
        lockfile.packages.push(LockedPackage {
            name: "shared".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_shared),
            ..LockedPackage::default()
        });

        let make_pkg = |name: &str, id: PackageInstanceId, path: &str| ScriptablePackage {
            name: name.into(),
            version: "1.0.0".into(),
            integrity: Some("sha512-x".into()),
            instance_id: Some(id),
            wrapper_id: None,
            store_path: std::path::PathBuf::from(path),
            pristine_path: std::path::PathBuf::from(path),
            source_integrity: "sha512-x".into(),
            graph_key_digest: None,
            scripts: HashMap::from([("postinstall".into(), "echo ok".into())]),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: TrustReason::StrictBinding,
            is_exclusively_optional: false,
        };

        // Two physical copies of `shared` (same `PackageInstanceId`): one nested
        // inside `outer`, one nested inside `other`, PLUS an unrelated nested
        // package `nested-independent` inside `outer` that has no dependency edge
        // to `outer` yet must still finish before `outer` runs.
        let id_nested = PackageInstanceId::derive("nested-ind", "1.0.0", "reg", "sha512-n");
        lockfile.packages.push(LockedPackage {
            name: "nested-ind".into(),
            version: "1.0.0".into(),
            instance_id: Some(id_nested),
            ..LockedPackage::default()
        });

        let outer = make_pkg("outer", id_outer, "/proj/node_modules/outer");
        let other = make_pkg("other", id_other, "/proj/node_modules/other");
        let shared_copy_1 = make_pkg(
            "shared",
            id_shared,
            "/proj/node_modules/outer/node_modules/shared",
        );
        let shared_copy_2 = make_pkg(
            "shared",
            id_shared,
            "/proj/node_modules/other/node_modules/shared",
        );
        let nested_ind = make_pkg(
            "nested-ind",
            id_nested,
            "/proj/node_modules/outer/node_modules/nested-ind",
        );

        let layers = package_build_layers(
            vec![&outer, &other, &shared_copy_1, &shared_copy_2, &nested_ind],
            &lockfile,
        );
        assert_eq!(
            layers.len(),
            2,
            "expected inner/dep layer then outer/consumer layer"
        );
        let layer0_paths: Vec<&str> = layers[0]
            .iter()
            .map(|p| p.store_path.to_str().unwrap())
            .collect();
        let layer1_paths: Vec<&str> = layers[1]
            .iter()
            .map(|p| p.store_path.to_str().unwrap())
            .collect();
        assert!(
            layer0_paths.contains(&"/proj/node_modules/outer/node_modules/shared")
                && layer0_paths.contains(&"/proj/node_modules/other/node_modules/shared")
                && layer0_paths.contains(&"/proj/node_modules/outer/node_modules/nested-ind"),
            "all multi-location copies and nested packages must run in layer 0: {layer0_paths:?}"
        );
        assert!(
            layer1_paths.contains(&"/proj/node_modules/outer")
                && layer1_paths.contains(&"/proj/node_modules/other"),
            "consumers and outer containers must run strictly after layer 0: {layer1_paths:?}"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod build_retry_tests {
    use super::BuildRetry;
    use crate::commands::rebuild::ProvenanceCheck;

    #[test]
    fn the_suggested_rebuild_command_passes_the_package_name_as_one_argument() {
        for name in [
            "sharp",
            "@scope/native-probe",
            "native probe",
            "-probe",
            "it's",
        ] {
            let command = BuildRetry::Rebuild(name).to_string();
            let inner = command
                .strip_prefix('`')
                .and_then(|c| c.strip_suffix('`'))
                .unwrap();
            let words = shlex::split(inner).unwrap();
            let after_rebuild = &words[2..];
            let arguments: Vec<&str> = after_rebuild
                .iter()
                .map(String::as_str)
                .skip_while(|word| *word == "--")
                .collect();
            assert_eq!(&words[..2], ["lpm", "rebuild"], "{command}");
            assert_eq!(arguments, [name], "{command}");
            assert_eq!(
                after_rebuild.first().map(String::as_str) == Some("--"),
                name.starts_with('-'),
                "{command}"
            );
        }
        assert_eq!(
            BuildRetry::Rebuild("@scope/native-probe").to_string(),
            "`lpm rebuild @scope/native-probe`"
        );
    }

    #[test]
    fn a_standalone_rebuild_retries_with_lpm_rebuild_and_an_install_with_its_own_command() {
        assert_eq!(
            BuildRetry::after(ProvenanceCheck::Lockfile, "@scope/native-probe").to_string(),
            "`lpm rebuild @scope/native-probe`"
        );
        assert_eq!(
            BuildRetry::after(ProvenanceCheck::CheckedByInstall, "@scope/native-probe").to_string(),
            "the command again",
            "`lpm rebuild` can't reach a global install's package, and an install's \
             one-run approval doesn't carry over to it"
        );
    }
}
