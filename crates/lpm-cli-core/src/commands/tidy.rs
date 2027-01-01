use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use glob::Pattern;
use lpm_common::{LpmError, write_file_atomic};
use lpm_registry::RegistryClient;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::commands::install::{FrozenLockfileMode, InstallOmitPolicy};
use crate::install_ui;
use crate::intelligence::{SourceImport, SourcePathFilter};
use crate::json_stream::{BorrowedJsonKey, StrictIgnoredJson};

mod evidence;

const DEPENDENCY_SECTIONS: [DependencySection; 4] = [
    DependencySection {
        key: "dependencies",
        label: "dependencies",
        fixable: true,
    },
    DependencySection {
        key: "devDependencies",
        label: "devDependencies",
        fixable: true,
    },
    DependencySection {
        key: "optionalDependencies",
        label: "optionalDependencies",
        fixable: true,
    },
    DependencySection {
        key: "peerDependencies",
        label: "peerDependencies",
        fixable: false,
    },
];

#[derive(Clone, Copy)]
struct DependencySection {
    key: &'static str,
    label: &'static str,
    fixable: bool,
}

#[derive(Debug, Clone, Serialize)]
struct UnusedDependency {
    name: String,
    section: &'static str,
    spec: String,
    fixable: bool,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct PhantomDependency {
    name: String,
    file: String,
    line: usize,
    import_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_via: Option<String>,
    /// The command that needs the package, when `package.json` scripts run it
    /// rather than sources importing the package.
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct IgnoredFinding {
    kind: &'static str,
    name: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct RemovedDependency {
    name: String,
    section: &'static str,
    spec: String,
}

#[derive(Debug, Clone, Serialize)]
struct TidyCounts {
    declared: usize,
    imported: usize,
    unused: usize,
    phantoms: usize,
    ignored: usize,
    removed: usize,
    remaining: usize,
}

#[derive(Debug, Clone, Serialize)]
struct TidyReport {
    success: bool,
    fixed: bool,
    manifest: String,
    counts: TidyCounts,
    unused: Vec<UnusedDependency>,
    phantoms: Vec<PhantomDependency>,
    removed: Vec<RemovedDependency>,
    ignored: Vec<IgnoredFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependency_skills: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    elapsed_ms: u128,
    /// What LPM Firewall bypass rules let through in the reinstall `--fix`
    /// runs, in the `security.firewall` shape other commands report.
    #[serde(skip_serializing_if = "Option::is_none")]
    security: Option<Value>,
}

#[derive(Default)]
struct TidyConfig {
    ignore_unused: Vec<CompiledPattern>,
    ignore_phantom: Vec<CompiledPattern>,
    ignore_paths: Vec<CompiledPattern>,
    /// When `ignore_paths` was inherited from the workspace root `lpm.toml`,
    /// holds this member's POSIX path relative to the workspace root so root
    /// patterns match against root-relative paths rather than member-relative ones.
    ignore_paths_prefix: Option<String>,
}

struct CompiledPattern {
    raw: String,
    pattern: Pattern,
}

impl CompiledPattern {
    fn new(raw: String, path: &Path, key: &str) -> Result<Self, LpmError> {
        let pattern = Pattern::new(&raw).map_err(|error| {
            LpmError::Config(format!(
                "invalid [tidy] {key} pattern `{raw}` in {}: {error}",
                path.display()
            ))
        })?;
        Ok(Self { raw, pattern })
    }

    fn matches(&self, value: &str) -> bool {
        self.raw == value || self.pattern.matches(value)
    }
}

pub async fn run(
    client: &RegistryClient,
    cwd: &Path,
    fix: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let start = Instant::now();
    let project_dir = cwd;
    let manifest_path = project_dir.join("package.json");
    let manifest_bytes = match lpm_common::read_regular_file_capped_with_metadata(
        &manifest_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((content, _)) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Err(LpmError::NotFound(format!(
                "no package.json found at {}",
                manifest_path.display()
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let manifest_text = std::str::from_utf8(&manifest_bytes).map_err(|error| {
        LpmError::PackageJson(format!(
            "package.json at {} is not valid UTF-8: {error}",
            manifest_path.display()
        ))
    })?;
    let mut manifest: Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(manifest_text))
        .map_err(|error| {
        LpmError::PackageJson(format!(
            "failed to parse package.json at {}: {error}",
            manifest_path.display()
        ))
    })?;
    let config = TidyConfig::load(project_dir)?;

    let mut analysis = analyze_project(project_dir, &manifest, manifest_text, &config, fix)?;
    if !json_output {
        for warning in &analysis.warnings {
            install_ui::warn_untrusted(&lpm_common::sanitize_terminal_inline(warning));
        }
    }
    let mut removed = Vec::new();
    let mut firewall_bypassed = crate::commands::install::FirewallBypassRecord::default();
    let mut completion = crate::commands::install::InstallCompletion::confirmed();

    if fix {
        (removed, firewall_bypassed, completion) = apply_fix(
            client,
            project_dir,
            &manifest_path,
            &manifest_bytes,
            &mut manifest,
            &analysis,
            json_output,
        )
        .await?;
        if !removed.is_empty() {
            analysis.remove_findings_resolved_by(&removed);
        }
    }
    // The install tidy runs does no skill work, so the skills of the
    // packages it removed are unlinked here.
    let dependency_skills = (!removed.is_empty()).then(|| {
        crate::commands::install_host::reconcile_dependency_skills(
            project_dir,
            crate::lpm_skills_config::LpmSkillsPreference::Config,
            InstallOmitPolicy::default(),
            false,
        )
    });
    completion.into_result(lpm_common::PoolAttributionRetry::ProjectInstall)?;

    let elapsed_ms = start.elapsed().as_millis();
    let remaining = analysis.unused.len() + analysis.phantoms.len();
    let report = TidyReport {
        success: remaining == 0,
        fixed: fix,
        manifest: relative_display(project_dir, &manifest_path),
        counts: TidyCounts {
            declared: analysis.declared_count,
            imported: analysis.imported_count,
            unused: analysis.unused.len(),
            phantoms: analysis.phantoms.len(),
            ignored: analysis.ignored.len(),
            removed: removed.len(),
            remaining,
        },
        unused: analysis.unused,
        phantoms: analysis.phantoms,
        removed,
        ignored: analysis.ignored,
        dependency_skills: dependency_skills
            .as_ref()
            .filter(|reconciled| !reconciled.is_quiet() || reconciled.unchanged > 0)
            .map(crate::dependency_skills::report_json),
        warnings: analysis
            .warnings
            .into_iter()
            .chain(
                dependency_skills
                    .iter()
                    .flat_map(|reconciled| reconciled.warnings.iter().cloned()),
            )
            .collect(),
        elapsed_ms,
        security: firewall_bypassed.security_json(),
    };

    if json_output {
        let mut report = serde_json::to_value(&report).map_err(LpmError::Json)?;
        crate::commands::install::attach_lockfile_libc_report(&mut report);
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(LpmError::Json)?
        );
    } else {
        if let Some(reconciled) = &dependency_skills {
            crate::dependency_skills::print_report(reconciled);
        }
        print_human_report(&report);
    }

    if report.counts.remaining > 0 {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

struct Analysis {
    warnings: Vec<String>,
    unused: Vec<UnusedDependency>,
    phantoms: Vec<PhantomDependency>,
    ignored: Vec<IgnoredFinding>,
    declared_count: usize,
    imported_count: usize,
}

impl Analysis {
    fn remove_findings_resolved_by(&mut self, removed: &[RemovedDependency]) {
        let removed_keys: HashSet<(&str, &str)> = removed
            .iter()
            .map(|dependency| (dependency.section, dependency.name.as_str()))
            .collect();
        self.unused.retain(|dependency| {
            !removed_keys.contains(&(dependency.section, dependency.name.as_str()))
        });
        self.declared_count -= removed.len();
    }
}

fn analyze_project(
    project_dir: &Path,
    manifest: &Value,
    manifest_text: &str,
    config: &TidyConfig,
    fix: bool,
) -> Result<Analysis, LpmError> {
    let declared = collect_declared_dependencies(manifest);
    let workspace_names = collect_workspace_member_names(project_dir, manifest)?;
    // Nothing is removed on the word of a source file the parser rejects.
    let unparsed = std::sync::Mutex::new(Vec::new());
    let (imports, tsconfig_content) =
        filtered_imports(project_dir, manifest, config, Some(&unparsed))?;
    let unparsed: HashSet<PathBuf> = unparsed
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .into_iter()
        .collect();
    let import_usage = ImportUsage::from_imports(imports, &declared);
    let script_tokens = collect_command_tokens(project_dir, manifest)?;
    let script_bins =
        collect_installed_bin_names(project_dir, declared.iter().map(|entry| &entry.name))?;
    let mut config_text = read_known_config_text(project_dir, Some(tsconfig_content.as_deref()))?;
    let has_config_text = !config_text.is_empty();
    config_text.push_str(&evidence::manifest_tool_settings(manifest));
    let mut config_usage = config_dependency_usage(&declared, &config_text)?;
    drop(config_text);
    mark_ambient_types(&declared, tsconfig_content.as_deref(), &mut config_usage);
    drop(tsconfig_content);
    let installed = collect_installed_packages(project_dir)?;
    let mut ignored = Vec::new();

    let declared_names: HashSet<&str> = declared.iter().map(|entry| entry.name.as_str()).collect();
    let imported_count = import_usage.used_packages.len();
    let uses_node_builtin = import_usage.uses_node_builtin;
    let imports_by_package = import_usage.imports_by_package;
    let mut used = import_usage.used_packages;
    absorb_type_package_usage(&mut used, uses_node_builtin);

    let unseen: Vec<&DeclaredDependency> = declared
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            !dependency_is_used(
                &entry.name,
                &used,
                &script_tokens,
                &script_bins,
                config_usage[*index],
                has_config_text,
            ) && !evidence::is_loaded_by_another(&entry.name, &declared_names)
        })
        .map(|(_, entry)| entry)
        .collect();
    let candidates: Vec<evidence::Candidate<'_>> = unseen
        .iter()
        .map(|entry| candidate(&entry.name, &script_bins))
        .collect();
    let unscanned = evidence::Scope::Unscanned {
        unparsed: &unparsed,
    };
    let evidence::Evidence {
        used: mut used_elsewhere,
        unread,
    } = evidence::used_in_files(project_dir, candidates, unscanned, &|path| {
        config.ignores_path(path)
    })?;
    mark_used_by_workspace_members(project_dir, &unseen, &script_bins, &mut used_elsewhere)?;
    mark_types_of_used_packages(&unseen, &mut used_elsewhere);

    let mut unused = Vec::new();
    for (entry, used_elsewhere) in unseen.into_iter().zip(used_elsewhere) {
        let name = &entry.name;
        if used_elsewhere {
            continue;
        }
        if let Some(pattern) = config.match_unused(name) {
            ignored.push(IgnoredFinding {
                kind: "unused",
                name: name.clone(),
                reason: format!("matched [tidy] ignore-unused pattern `{pattern}`"),
            });
            continue;
        }
        unused.push(UnusedDependency {
            name: name.clone(),
            section: entry.section.label,
            spec: entry.spec.clone(),
            fixable: entry.section.fixable,
            reason: if entry.section.fixable {
                "not imported, referenced by scripts, or found in known config files".to_string()
            } else {
                "peerDependencies are report-only because packages may expose peer contracts to consumers".to_string()
            },
        });
    }

    if fix && unused.iter().any(|dep| dep.fixable) {
        if let Some(path) = unread.first() {
            return Err(LpmError::Tidy(format!(
                "{} is too large to read, and may use a package that looks unused; exclude it with [tidy] ignore-paths in lpm.toml",
                relative_display(project_dir, &project_dir.join(path))
            )));
        }
        if let Some(path) = unparsed.iter().min() {
            let full_path = project_dir.join(path);
            let display = relative_display(project_dir, &full_path);
            if std::fs::symlink_metadata(&full_path)
                .is_ok_and(|meta| meta.len() > lpm_ast::SOURCE_SCAN_MAX_FILE_BYTES)
            {
                return Err(LpmError::Tidy(format!(
                    "{display} exceeds the source scan size limit, and may use a package that looks unused; exclude it with [tidy] ignore-paths in lpm.toml"
                )));
            }
            return Err(LpmError::Tidy(format!(
                "{display} has syntax LPM can't parse, and may use a package that looks unused; exclude it with [tidy] ignore-paths in lpm.toml"
            )));
        }
    }

    let workspace_names: HashSet<&str> = workspace_names.iter().map(String::as_str).collect();
    let raw_phantoms = lpm_ast::analyze_phantom_summaries(
        imports_by_package.iter().map(|(name, summary)| {
            (
                name.as_str(),
                summary.first.file.as_ref(),
                summary.first.line,
                summary.count,
            )
        }),
        &declared_names,
        &workspace_names,
        &installed,
    );
    let mut phantoms = Vec::new();
    for phantom in raw_phantoms {
        if let Some(pattern) = config.match_phantom(&phantom.package_name) {
            ignored.push(IgnoredFinding {
                kind: "phantom",
                name: phantom.package_name,
                reason: format!("matched [tidy] ignore-phantom pattern `{pattern}`"),
            });
            continue;
        }

        phantoms.push(PhantomDependency {
            name: phantom.package_name,
            file: relative_display(project_dir, &phantom.file),
            line: phantom.line,
            import_count: phantom.import_count,
            available_via: phantom.available_via,
            command: None,
        });
    }
    phantoms.extend(undeclared_commands(
        project_dir,
        manifest,
        manifest_text,
        &declared_names,
        &script_bins,
        config,
        &mut ignored,
    )?);

    unused.sort_by(|a, b| a.section.cmp(b.section).then_with(|| a.name.cmp(&b.name)));
    ignored.sort_by(|a, b| a.kind.cmp(b.kind).then_with(|| a.name.cmp(&b.name)));

    let unread_set: HashSet<&PathBuf> = unread.iter().collect();
    let mut warnings: Vec<String> = unparsed
        .iter()
        .filter(|path| !unread_set.contains(path))
        .map(|path| {
            let full_path = project_dir.join(path);
            let display = relative_display(project_dir, &full_path);
            if std::fs::symlink_metadata(&full_path)
                .is_ok_and(|meta| meta.len() > lpm_ast::SOURCE_SCAN_MAX_FILE_BYTES)
            {
                format!(
                    "{display} exceeds the source scan size limit, so its imports aren't checked; the packages it names count as used"
                )
            } else {
                format!(
                    "{display} has syntax LPM can't parse, so its imports aren't checked; the packages it names count as used"
                )
            }
        })
        .chain(unread.iter().map(|path| {
            format!(
                "{} is too large to read, so the packages it uses may be reported as unused",
                relative_display(project_dir, &project_dir.join(path))
            )
        }))
        .collect();
    warnings.sort_unstable();

    Ok(Analysis {
        warnings,
        unused,
        phantoms,
        ignored,
        declared_count: declared.len(),
        imported_count,
    })
}

fn candidate<'a>(
    name: &'a str,
    installed_bins: &'a HashMap<String, BTreeSet<String>>,
) -> evidence::Candidate<'a> {
    let mut commands = evidence::commands_of(name);
    commands.extend(
        installed_bins
            .get(name)
            .into_iter()
            .flatten()
            .map(String::as_str),
    );
    evidence::Candidate { name, commands }
}

/// Marks what members of the workspace this package is the root of use from
/// it: they can import its packages and run their commands. A member that
/// declares a package itself uses its own.
fn mark_used_by_workspace_members(
    project_dir: &Path,
    unseen: &[&DeclaredDependency],
    installed_bins: &HashMap<String, BTreeSet<String>>,
    used: &mut [bool],
) -> Result<(), LpmError> {
    use lpm_common::file_pool;
    use std::sync::atomic::{AtomicBool, Ordering};

    if !used.contains(&false) {
        return Ok(());
    }
    let workspace = crate::workspace_discovery_cache::discover_workspace(project_dir)
        .map_err(|error| LpmError::Workspace(error.to_string()))?;
    let Some(workspace) = workspace
        .filter(|workspace| lpm_workspace::is_same_directory(&workspace.root, project_dir))
    else {
        return Ok(());
    };
    let members: Vec<_> = workspace
        .members
        .iter()
        .filter(|member| !lpm_workspace::is_same_directory(&member.path, project_dir))
        .collect();
    let candidates = unseen
        .iter()
        .map(|entry| candidate(&entry.name, installed_bins))
        .collect();
    let scanner = evidence::CandidateScanner::new(candidates)?;
    let names = evidence::NameFinder::new(unseen.iter().map(|entry| entry.name.as_str()))?;
    let found: Vec<AtomicBool> = used.iter().map(|used| AtomicBool::new(*used)).collect();
    let mark = |index: usize| found[index].store(true, Ordering::Relaxed);
    let scan_member = |member: &lpm_workspace::WorkspaceMember| -> Result<usize, LpmError> {
        let package = &member.package;
        let wanted: Vec<bool> = unseen
            .iter()
            .zip(&found)
            .map(|(entry, found)| {
                !found.load(Ordering::Relaxed)
                    && !package.dependencies.contains_key(&entry.name)
                    && !package.dev_dependencies.contains_key(&entry.name)
                    && !package.optional_dependencies.contains_key(&entry.name)
            })
            .collect();
        if !wanted.contains(&true) {
            return Ok(0);
        }
        let manifest: Value =
            serde_json::from_str(lpm_common::strip_utf8_bom_str(&read_tidy_text(
                &member.path.join("package.json"),
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
            )?))
            .map_err(|error| LpmError::PackageJson(error.to_string()))?;
        let tokens = collect_command_tokens(&member.path, &manifest)?;
        let declared: HashSet<&str> = [
            &package.dependencies,
            &package.dev_dependencies,
            &package.optional_dependencies,
        ]
        .into_iter()
        .flat_map(|dependencies| dependencies.keys().map(String::as_str))
        .collect();
        let settings = evidence::manifest_tool_settings(&manifest);
        names.find(&settings, |index| {
            if wanted[index] {
                mark(index);
            }
        });
        for (index, entry) in unseen.iter().enumerate() {
            let name = &entry.name;
            if wanted[index]
                && (conservative_dev_tool_keep(name, &tokens, !settings.is_empty())
                    || evidence::is_loaded_by_another(name, &declared)
                    || script_mentions_dependency(name, &tokens, installed_bins))
            {
                mark(index);
            }
        }
        let (files, unread) = scanner.scan(
            &member.path,
            &wanted,
            evidence::Scope::EveryFile,
            &|_| false,
            &found,
        )?;
        if !unread.is_empty() {
            (0..wanted.len())
                .filter(|index| wanted[*index])
                .for_each(mark);
        }
        Ok(files)
    };
    file_pool::map_folders(members, scan_member, |files| {
        file_pool::time_to_list(*files) + file_pool::time_to_read(*files, 0)
    })?;
    for (used, found) in used.iter_mut().zip(found) {
        *used = found.into_inner();
    }
    Ok(())
}

/// Marks the `@types` package of each package marked as used.
fn mark_types_of_used_packages(unseen: &[&DeclaredDependency], used: &mut [bool]) {
    let types: HashSet<String> = unseen
        .iter()
        .zip(used.iter())
        .filter(|(_, used)| **used)
        .filter_map(|(entry, _)| lpm_ast::definitely_typed_package_name(&entry.name))
        .collect();
    for (entry, used) in unseen.iter().zip(used) {
        *used |= types.contains(&entry.name);
    }
}

/// Packages known to provide a command that a `package.json` script starts,
/// when neither this package nor its workspace root declares any of them.
fn undeclared_commands(
    project_dir: &Path,
    manifest: &Value,
    manifest_text: &str,
    declared: &HashSet<&str>,
    installed_bins: &HashMap<String, BTreeSet<String>>,
    config: &TidyConfig,
    ignored: &mut Vec<IgnoredFinding>,
) -> Result<Vec<PhantomDependency>, LpmError> {
    let mut found: BTreeMap<String, (&'static [&'static str], &str, usize)> = BTreeMap::new();
    for (script, command) in manifest
        .get("scripts")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        for program in command
            .as_str()
            .map(evidence::started_programs)
            .into_iter()
            .flatten()
        {
            let Some(providers) = evidence::providers_of_command(&program) else {
                continue;
            };
            if providers.iter().any(|provider| declared.contains(provider))
                || installed_bins.values().any(|bins| bins.contains(&program))
            {
                continue;
            }
            found.entry(program).or_insert((providers, script, 0)).2 += 1;
        }
    }
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let from_the_root = workspace_root_dependencies(project_dir)?;
    let own_name = manifest.get("name").and_then(Value::as_str);
    let mut undeclared = Vec::new();
    for (program, (providers, script, count)) in found {
        if providers
            .iter()
            .any(|provider| from_the_root.contains(*provider) || own_name == Some(*provider))
        {
            continue;
        }
        let package = providers[0];
        if let Some(pattern) = config.match_phantom(package) {
            ignored.push(IgnoredFinding {
                kind: "phantom",
                name: package.to_string(),
                reason: format!("matched [tidy] ignore-phantom pattern `{pattern}`"),
            });
            continue;
        }
        undeclared.push(PhantomDependency {
            name: package.to_string(),
            file: "package.json".to_string(),
            line: script_line(manifest_text, script),
            import_count: count,
            available_via: None,
            command: Some(program),
        });
    }
    Ok(undeclared)
}

/// The line of `package.json` that defines `script`.
fn script_line(manifest_text: &str, script: &str) -> usize {
    let key = Value::String(script.to_string()).to_string();
    let scripts = manifest_text.find("\"scripts\"").unwrap_or(0);
    let offset = manifest_text[scripts..]
        .find(&key)
        .map_or(scripts, |offset| scripts + offset);
    manifest_text[..offset].matches('\n').count() + 1
}

/// The packages the workspace root declares, whose commands its members'
/// scripts can run too.
fn workspace_root_dependencies(project_dir: &Path) -> Result<HashSet<String>, LpmError> {
    let Ok(Some(workspace)) = crate::workspace_discovery_cache::find_project_workspace(project_dir)
    else {
        return Ok(HashSet::new());
    };
    if !workspace.declared || lpm_workspace::is_same_directory(&workspace.root, project_dir) {
        return Ok(HashSet::new());
    }
    let content = read_tidy_text(
        &workspace.root.join("package.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )?;
    let manifest: Value = serde_json::from_str(lpm_common::strip_utf8_bom_str(&content))
        .map_err(|error| LpmError::PackageJson(error.to_string()))?;
    Ok(collect_declared_dependencies(&manifest)
        .into_iter()
        .map(|dependency| dependency.name)
        .collect())
}

/// Marks the `@types` packages TypeScript loads without an import. It loads
/// every installed one unless `compilerOptions.types` lists those to load,
/// which a config this one extends may do.
fn mark_ambient_types(declared: &[DeclaredDependency], tsconfig: Option<&str>, used: &mut [bool]) {
    let Some(config) = tsconfig.and_then(crate::intelligence::parse_jsonc) else {
        return;
    };
    let listed = config
        .pointer("/compilerOptions/types")
        .and_then(Value::as_array);
    for (index, dependency) in declared.iter().enumerate() {
        let Some(types_name) = dependency.name.strip_prefix("@types/") else {
            continue;
        };
        used[index] |= listed.is_none_or(|listed| {
            listed.iter().filter_map(Value::as_str).any(|entry| {
                entry == dependency.name
                    || entry
                        .split('/')
                        .next()
                        .is_some_and(|package| package == types_name)
            })
        });
    }
}

#[derive(Clone)]
struct DeclaredDependency {
    name: String,
    section: DependencySection,
    spec: String,
}

fn collect_declared_dependencies(manifest: &Value) -> Vec<DeclaredDependency> {
    let mut declared = Vec::new();
    for section in DEPENDENCY_SECTIONS {
        let Some(entries) = manifest.get(section.key).and_then(Value::as_object) else {
            continue;
        };
        for (name, spec) in entries {
            let Some(spec) = spec.as_str() else {
                continue;
            };
            declared.push(DeclaredDependency {
                name: name.clone(),
                section,
                spec: spec.to_string(),
            });
        }
    }
    declared.sort_by(|a, b| {
        a.section
            .label
            .cmp(b.section.label)
            .then_with(|| a.name.cmp(&b.name))
    });
    declared
}

struct PackageImportSummary {
    first: SourceImport,
    count: usize,
}

struct ImportUsage {
    used_packages: BTreeSet<String>,
    imports_by_package: BTreeMap<String, PackageImportSummary>,
    uses_node_builtin: bool,
}

impl ImportUsage {
    fn from_imports(imports: Vec<SourceImport>, declared: &[DeclaredDependency]) -> Self {
        let declared_names: HashSet<&str> =
            declared.iter().map(|entry| entry.name.as_str()).collect();
        let mut pkg_ids: HashMap<String, u32> = HashMap::new();
        let mut summaries: Vec<(String, PackageImportSummary)> = Vec::new();
        let mut file_ids: HashMap<Arc<Path>, u32> = HashMap::new();
        let mut last_file_ptr: usize = 0;
        let mut last_file_id: u32 = 0;
        let mut seen: HashSet<(u32, u32, usize)> = HashSet::new();
        let mut used_packages: BTreeSet<String> = BTreeSet::new();
        let mut uses_node_builtin = false;

        for import in imports {
            if import.plugin_hint {
                if let Some(raw_pkg) = import.package_name.as_deref()
                    && declared_names.contains(raw_pkg)
                {
                    used_packages.insert(raw_pkg.to_owned());
                }
                continue;
            }
            // A type reference names a types package, not a module to load.
            if !import.type_reference
                && lpm_common::node_builtins::is_node_builtin(&import.specifier)
            {
                if import.specifier == "buffer" && declared_names.contains("buffer") {
                    used_packages.insert("buffer".to_owned());
                }
                uses_node_builtin = true;
                continue;
            }
            let Some(raw_pkg) = import.package_name.as_deref() else {
                continue;
            };
            let resolved_pkg: Cow<'_, str> =
                if import.type_reference && !declared_names.contains(raw_pkg) {
                    lpm_ast::definitely_typed_package_name(raw_pkg)
                        .map(Cow::Owned)
                        .unwrap_or(Cow::Borrowed(raw_pkg))
                } else {
                    Cow::Borrowed(raw_pkg)
                };

            let file_ptr = Arc::as_ptr(&import.file) as *const () as usize;
            let file_id = if file_ptr == last_file_ptr && last_file_ptr != 0 {
                last_file_id
            } else {
                let next_id = u32::try_from(file_ids.len()).unwrap_or(u32::MAX);
                let id = *file_ids.entry(Arc::clone(&import.file)).or_insert(next_id);
                last_file_ptr = file_ptr;
                last_file_id = id;
                id
            };

            if let Some(&pkg_id) = pkg_ids.get(resolved_pkg.as_ref()) {
                if !seen.insert((pkg_id, file_id, import.line)) {
                    continue;
                }
                summaries[pkg_id as usize].1.count += 1;
            } else {
                let pkg_name = resolved_pkg.into_owned();
                let pkg_id = u32::try_from(summaries.len()).unwrap_or(u32::MAX);
                seen.insert((pkg_id, file_id, import.line));
                pkg_ids.insert(pkg_name.clone(), pkg_id);
                summaries.push((
                    pkg_name,
                    PackageImportSummary {
                        first: import,
                        count: 1,
                    },
                ));
            }
        }

        used_packages.extend(pkg_ids.into_keys());
        let imports_by_package: BTreeMap<String, PackageImportSummary> =
            summaries.into_iter().collect();

        Self {
            used_packages,
            imports_by_package,
            uses_node_builtin,
        }
    }
}

fn filtered_imports(
    project_dir: &Path,
    manifest: &Value,
    config: &TidyConfig,
    unparsed: Option<&std::sync::Mutex<Vec<PathBuf>>>,
) -> Result<(Vec<SourceImport>, Option<String>), LpmError> {
    let mut entrypoints = Vec::new();
    for field in ["main", "module", "types", "typings", "exports", "bin"] {
        if let Some(value) = manifest.get(field) {
            collect_entrypoints(value, &mut entrypoints);
        }
    }
    let script_files = manifest
        .get("scripts")
        .and_then(Value::as_object)
        .map(|scripts| {
            lpm_ast::extract_script_entrypoints(scripts.values().filter_map(Value::as_str))
        })
        .unwrap_or_default();
    let skip_closure = |path: &Path, is_directory: bool| config.matches_path(path, is_directory);
    let skip_filter: Option<SourcePathFilter<'_>> =
        (!config.ignore_paths.is_empty()).then_some(&skip_closure as SourcePathFilter<'_>);

    lpm_ast::scan_dependency_imports_checked_with_script_files(
        project_dir,
        skip_filter,
        &entrypoints,
        &script_files,
        unparsed,
    )
    .map_err(LpmError::Io)
}

fn collect_entrypoints(value: &Value, paths: &mut Vec<String>) {
    match value {
        Value::String(path) => paths.push(path.strip_prefix("./").unwrap_or(path).to_owned()),
        Value::Object(entries) => {
            for entry in entries.values() {
                collect_entrypoints(entry, paths);
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                collect_entrypoints(entry, paths);
            }
        }
        _ => {}
    }
}

fn absorb_type_package_usage(used: &mut BTreeSet<String>, uses_node_builtin: bool) {
    let imported: Vec<String> = used.iter().cloned().collect();
    for package in imported {
        if let Some(types_package) = lpm_ast::definitely_typed_package_name(&package) {
            used.insert(types_package);
        }
    }
    if uses_node_builtin {
        used.insert("@types/node".to_string());
    }
}

fn dependency_is_used(
    name: &str,
    imported: &BTreeSet<String>,
    script_tokens: &BTreeSet<String>,
    script_bins: &HashMap<String, BTreeSet<String>>,
    mentioned_in_config: bool,
    has_config_text: bool,
) -> bool {
    imported.contains(name)
        || script_mentions_dependency(name, script_tokens, script_bins)
        || mentioned_in_config
        || conservative_dev_tool_keep(name, script_tokens, has_config_text)
}

fn script_mentions_dependency(
    name: &str,
    script_tokens: &BTreeSet<String>,
    script_bins: &HashMap<String, BTreeSet<String>>,
) -> bool {
    if script_tokens.contains(name) {
        return true;
    }
    if let Some(bins) = script_bins.get(name)
        && bins.iter().any(|bin| script_tokens.contains(bin))
    {
        return true;
    }
    fallback_bin_is_used(name, script_tokens)
}

fn fallback_bin_is_used(name: &str, script_tokens: &BTreeSet<String>) -> bool {
    let unscoped = name
        .strip_prefix('@')
        .and_then(|rest| rest.split_once('/'))
        .map_or(name, |(_, unscoped)| unscoped);
    if script_tokens.contains(unscoped)
        || evidence::commands_of(name)
            .iter()
            .any(|command| script_tokens.contains(*command))
    {
        return true;
    }
    match name {
        "typescript" => script_tokens.contains("tsc") || script_tokens.contains("tsserver"),
        "webpack-cli" => script_tokens.contains("webpack"),
        "@biomejs/biome" => script_tokens.contains("biome"),
        "@angular/cli" => script_tokens.contains("ng"),
        "@nestjs/cli" => script_tokens.contains("nest"),
        "@sveltejs/kit" => script_tokens.contains("svelte-kit"),
        _ => false,
    }
}

fn fallback_bin_names(name: &str) -> BTreeSet<String> {
    let mut bins = BTreeSet::new();
    if let Some((_scope, unscoped)) = name.strip_prefix('@').and_then(|rest| rest.split_once('/')) {
        bins.insert(unscoped.to_string());
    } else {
        bins.insert(name.to_string());
    }

    match name {
        "typescript" => {
            bins.insert("tsc".to_string());
            bins.insert("tsserver".to_string());
        }
        "webpack-cli" => {
            bins.insert("webpack".to_string());
        }
        "@biomejs/biome" => {
            bins.insert("biome".to_string());
        }
        "@angular/cli" => {
            bins.insert("ng".to_string());
        }
        "@nestjs/cli" => {
            bins.insert("nest".to_string());
        }
        "@sveltejs/kit" => {
            bins.insert("svelte-kit".to_string());
        }
        _ => {}
    }

    bins
}

fn config_dependency_usage(
    declared: &[DeclaredDependency],
    config_text: &str,
) -> Result<Vec<bool>, LpmError> {
    let mut usage = vec![false; declared.len()];
    if declared.is_empty() || config_text.is_empty() {
        return Ok(usage);
    }

    let mut pattern_indices: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, dependency) in declared.iter().enumerate() {
        if !dependency.name.is_empty() {
            pattern_indices
                .entry(dependency.name.as_str())
                .or_default()
                .push(index);
        }
    }
    if pattern_indices.is_empty() {
        return Ok(usage);
    }

    let (names, indices): (Vec<&str>, Vec<Vec<usize>>) = pattern_indices.into_iter().unzip();
    evidence::NameFinder::new(names.into_iter())?.find(config_text, |name| {
        for index in &indices[name] {
            usage[*index] = true;
        }
    });
    Ok(usage)
}

fn conservative_dev_tool_keep(
    name: &str,
    script_tokens: &BTreeSet<String>,
    has_config_text: bool,
) -> bool {
    if script_tokens.is_empty() && !has_config_text {
        return false;
    }
    name.starts_with("eslint-")
        || name.starts_with("@typescript-eslint/")
        || name.starts_with("@eslint/")
        || name.starts_with("babel-")
        || name.starts_with("@babel/")
        || name.starts_with("postcss-")
        || name.starts_with("tailwindcss")
        || matches!(
            name,
            "eslint"
                | "prettier"
                | "postcss"
                | "typescript"
                | "vite"
                | "vitest"
                | "jest"
                | "ts-jest"
                | "babel-jest"
                | "webpack"
                | "webpack-cli"
                | "rollup"
                | "parcel"
                | "next"
                | "nuxt"
                | "svelte"
        )
}

/// The words of the package's scripts, and of the commands in its `lpm.json`.
fn collect_command_tokens(
    project_dir: &Path,
    manifest: &Value,
) -> Result<BTreeSet<String>, LpmError> {
    let mut tokens = collect_script_tokens(manifest);
    if let Some(config) = read_tidy_lpm_json(project_dir)? {
        let services = config.services.values().map(|service| &service.command);
        let tasks = config
            .tasks
            .values()
            .filter_map(|task| task.command.as_ref());
        for command in services.chain(tasks) {
            tokens.extend(
                tokenize_script(command)
                    .into_iter()
                    .filter(|token| !token_is_assignment(token)),
            );
        }
    }
    Ok(tokens)
}

fn collect_script_tokens(manifest: &Value) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let Some(scripts) = manifest.get("scripts").and_then(Value::as_object) else {
        return tokens;
    };
    for script in scripts.values().filter_map(Value::as_str) {
        for token in tokenize_script(script) {
            if !token_is_assignment(&token) {
                tokens.insert(token);
            }
        }
    }
    tokens
}

fn tokenize_script(script: &str) -> Vec<String> {
    let mut tokens: Vec<String> = lpm_runner::shell_words::all_commands(script)
        .into_iter()
        .flatten()
        .collect();
    let mut current = String::new();
    let mut quote = None;

    for ch in script.chars() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            ' ' | '\t' | '\r' | '\n' | '&' | '|' | ';' | '(' | ')' | '<' | '>' => {
                push_script_token(&mut tokens, &mut current);
            }
            _ => current.push(ch),
        }
    }
    push_script_token(&mut tokens, &mut current);
    let mut loaders = Vec::new();
    let mut expects_loader = false;
    for token in &tokens {
        let loader = if expects_loader {
            expects_loader = false;
            Some(token.as_str())
        } else if matches!(
            token.as_str(),
            "--import" | "--loader" | "--experimental-loader" | "--require" | "-r"
        ) {
            expects_loader = true;
            None
        } else {
            token.split_once('=').and_then(|(option, value)| {
                matches!(
                    option,
                    "--import" | "--loader" | "--experimental-loader" | "--require"
                )
                .then_some(value)
            })
        };
        if let Some(loader) = loader
            && let Some(package) = crate::intelligence::extract_package_name(loader)
        {
            loaders.push(package);
        }
    }
    tokens.extend(loaders);
    tokens
}

fn push_script_token(tokens: &mut Vec<String>, current: &mut String) {
    let token = current
        .trim_matches(|ch: char| matches!(ch, ',' | ':' | '"' | '\'' | '`'))
        .trim();
    if !token.is_empty() {
        tokens.push(token.to_string());
    }
    current.clear();
}

fn token_is_assignment(token: &str) -> bool {
    let Some((name, value)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !value.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

fn collect_installed_bin_names<'a>(
    project_dir: &Path,
    package_names: impl Iterator<Item = &'a String>,
) -> Result<HashMap<String, BTreeSet<String>>, LpmError> {
    let mut bins = HashMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let node_modules = project_dir.join("node_modules");
    let mut manifest = PathBuf::with_capacity(node_modules.as_os_str().len() + 64);

    for name in package_names {
        if !seen.insert(name.as_str()) {
            continue;
        }
        manifest.clear();
        manifest.push(&node_modules);
        manifest.push(name);
        manifest.push("package.json");
        let content = match lpm_common::read_text_regular_file_capped_with_metadata(
            &manifest,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok((content, _)) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => continue,
            Err(error) => return Err(error.into()),
        };
        let Some(package_bins) = parse_installed_bin_names(&content, name).map_err(|error| {
            LpmError::Tidy(format!(
                "failed to parse installed package manifest {} while analyzing scripts: {error}",
                manifest.display()
            ))
        })?
        else {
            continue;
        };
        bins.insert(name.clone(), package_bins);
    }
    Ok(bins)
}

fn parse_installed_bin_names(
    content: &str,
    package_name: &str,
) -> Result<Option<BTreeSet<String>>, serde_json::Error> {
    let stripped = lpm_common::strip_utf8_bom_str(content);
    let parsed: InstalledBinManifest = serde_json::from_str(stripped)?;
    Ok(match parsed.bin {
        Some(BinManifestField::String) => Some(fallback_bin_names(package_name)),
        Some(BinManifestField::Object(bins)) if !bins.is_empty() => Some(bins),
        _ => None,
    })
}

enum BinManifestField {
    String,
    Object(BTreeSet<String>),
    Other,
}

impl<'de> Deserialize<'de> for BinManifestField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BinFieldVisitor;

        impl<'de> Visitor<'de> for BinFieldVisitor {
            type Value = BinManifestField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value for package.json bin field")
            }

            fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(BinManifestField::String)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut keys = BTreeSet::new();
                while let Some((key, _value)) = map.next_entry::<String, StrictIgnoredJson>()? {
                    keys.insert(key);
                }
                Ok(BinManifestField::Object(keys))
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(BinManifestField::Other)
            }
            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(BinManifestField::Other)
            }
            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(BinManifestField::Other)
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(BinManifestField::Other)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(BinManifestField::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(BinManifestField::Other)
            }
        }

        deserializer.deserialize_any(BinFieldVisitor)
    }
}

struct InstalledBinManifest {
    bin: Option<BinManifestField>,
}

impl<'de> Deserialize<'de> for InstalledBinManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ManifestVisitor;

        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = InstalledBinManifest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json document")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut bin = None;
                while let Some(key) = map.next_key::<BorrowedJsonKey<'de>>()? {
                    if key == "bin" {
                        bin = Some(map.next_value::<BinManifestField>()?);
                    } else {
                        let _ = map.next_value::<StrictIgnoredJson>()?;
                    }
                }
                Ok(InstalledBinManifest { bin })
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(InstalledBinManifest { bin: None })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(InstalledBinManifest { bin: None })
            }
        }

        deserializer.deserialize_any(ManifestVisitor)
    }
}

struct WorkspaceNameManifest {
    name: Option<String>,
}

impl<'de> Deserialize<'de> for WorkspaceNameManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameField(Option<String>);

        impl<'de> Deserialize<'de> for NameField {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct NameVisitor;
                impl<'de> Visitor<'de> for NameVisitor {
                    type Value = NameField;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value for package.json name field")
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(NameField(Some(v.to_owned())))
                    }
                    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                        Ok(NameField(Some(v)))
                    }
                    fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                        Ok(NameField(None))
                    }
                    fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                        Ok(NameField(None))
                    }
                    fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                        Ok(NameField(None))
                    }
                    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                        Ok(NameField(None))
                    }
                    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(NameField(None))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                        Ok(NameField(None))
                    }
                    fn visit_map<A: MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        while map
                            .next_entry::<BorrowedJsonKey<'de>, StrictIgnoredJson>()?
                            .is_some()
                        {}
                        Ok(NameField(None))
                    }
                }
                deserializer.deserialize_any(NameVisitor)
            }
        }

        struct ManifestVisitor;
        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = WorkspaceNameManifest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a workspace package.json document")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut name = None;
                while let Some(key) = map.next_key::<BorrowedJsonKey<'de>>()? {
                    if key == "name" {
                        name = map.next_value::<NameField>()?.0;
                    } else {
                        let _ = map.next_value::<StrictIgnoredJson>()?;
                    }
                }
                Ok(WorkspaceNameManifest { name })
            }

            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(WorkspaceNameManifest { name: None })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(WorkspaceNameManifest { name: None })
            }
        }

        deserializer.deserialize_any(ManifestVisitor)
    }
}

fn read_known_config_text(
    project_dir: &Path,
    preloaded_tsconfig: Option<Option<&str>>,
) -> Result<String, LpmError> {
    static CONFIG_FILES: &[&str] = &[
        ".babelrc",
        ".eslintrc",
        ".eslintrc.cjs",
        ".eslintrc.js",
        ".eslintrc.json",
        ".prettierrc",
        ".prettierrc.cjs",
        ".prettierrc.js",
        ".prettierrc.json",
        "babel.config.cjs",
        "babel.config.js",
        "eslint.config.cjs",
        "eslint.config.js",
        "jest.config.cjs",
        "jest.config.js",
        "next.config.js",
        "nuxt.config.js",
        "postcss.config.cjs",
        "postcss.config.js",
        "prettier.config.cjs",
        "prettier.config.js",
        "rollup.config.js",
        "tailwind.config.cjs",
        "tailwind.config.js",
        "tsconfig.json",
        "vite.config.js",
        "vite.config.ts",
        "vitest.config.js",
        "vitest.config.ts",
        "webpack.config.js",
    ];

    const MAX_TOTAL_CONFIG_BYTES: usize = 64 * 1024 * 1024;

    let mut text = String::with_capacity(8192);
    let mut path = PathBuf::with_capacity(project_dir.as_os_str().len() + 32);
    for file in CONFIG_FILES {
        path.clear();
        path.push(project_dir);
        path.push(file);
        let content: Cow<'_, str> = if *file == "tsconfig.json"
            && let Some(preloaded) = preloaded_tsconfig
        {
            match preloaded {
                Some(content) => Cow::Borrowed(content),
                None => continue,
            }
        } else {
            match read_tidy_text(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
                Ok(content) => Cow::Owned(content),
                Err(lpm_common::BoundedReadError::NotFound { .. }) => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let next_len = text
            .len()
            .checked_add(content.len())
            .and_then(|len| len.checked_add(1))
            .ok_or_else(|| {
                LpmError::Tidy(format!(
                    "known tidy config files exceed the {MAX_TOTAL_CONFIG_BYTES}-byte aggregate limit"
                ))
            })?;
        if next_len > MAX_TOTAL_CONFIG_BYTES {
            return Err(LpmError::Tidy(format!(
                "known tidy config files exceed the {MAX_TOTAL_CONFIG_BYTES}-byte aggregate limit at {}",
                path.display()
            )));
        }
        text.push_str(&content);
        text.push('\n');
    }
    Ok(text)
}

fn collect_installed_packages(project_dir: &Path) -> Result<HashSet<String>, LpmError> {
    let mut packages = HashSet::new();
    let node_modules = project_dir.join("node_modules");
    let entries = match std::fs::read_dir(&node_modules) {
        Ok(entries) => entries,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(packages),
        Err(source) => {
            return Err(LpmError::Io(tidy_io_error(
                "read installed package directory",
                &node_modules,
                source,
            )));
        }
    };

    for entry in entries {
        let entry = entry.map_err(|source| {
            LpmError::Io(tidy_io_error(
                "read installed package entry",
                &node_modules,
                source,
            ))
        })?;
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if name.starts_with('@') {
            let file_type = entry.file_type().map_err(|source| {
                LpmError::Io(tidy_io_error(
                    "inspect installed package scope",
                    &path,
                    source,
                ))
            })?;
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let scoped = std::fs::read_dir(&path).map_err(|source| {
                LpmError::Io(tidy_io_error("read installed package scope", &path, source))
            })?;
            for child in scoped {
                let child = child.map_err(|source| {
                    LpmError::Io(tidy_io_error(
                        "read installed scoped package entry",
                        &path,
                        source,
                    ))
                })?;
                if let Some(child_name) = child.file_name().to_str() {
                    packages.insert(format!("{name}/{child_name}"));
                }
            }
        } else {
            packages.insert(name);
        }
    }

    Ok(packages)
}

fn collect_workspace_member_names(
    project_dir: &Path,
    manifest: &Value,
) -> Result<BTreeSet<String>, LpmError> {
    let mut names = BTreeSet::new();
    let mut patterns = Vec::new();
    match manifest.get("workspaces") {
        Some(Value::Array(items)) => {
            patterns.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
        }
        Some(Value::Object(map)) => {
            if let Some(Value::Array(items)) = map.get("packages") {
                patterns.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
            }
        }
        _ => {}
    }

    let root_manifest = project_dir.join("package.json");
    for pattern in patterns {
        let absolute = project_dir.join(pattern).join("package.json");
        let glob_pattern = absolute.to_string_lossy().to_string();
        let paths = glob::glob(&glob_pattern).map_err(|error| {
            LpmError::Workspace(format!("invalid workspace glob `{glob_pattern}`: {error}"))
        })?;
        for path in paths {
            let path = path.map_err(|error| {
                LpmError::Workspace(format!(
                    "failed to enumerate workspace glob `{glob_pattern}`: {error}"
                ))
            })?;
            if path == root_manifest {
                continue;
            }
            let content = read_tidy_text(&path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)?;
            let parsed = serde_json::from_str::<WorkspaceNameManifest>(
                lpm_common::strip_utf8_bom_str(&content),
            )
            .map_err(|error| {
                LpmError::PackageJson(format!(
                    "failed to parse workspace package manifest {} during tidy analysis: {error}",
                    path.display()
                ))
            })?;
            if let Some(name) = parsed.name {
                names.insert(name);
            }
        }
    }

    Ok(names)
}

fn read_tidy_text(path: &Path, limit: u64) -> Result<String, lpm_common::BoundedReadError> {
    lpm_common::read_text_regular_file_capped_with_metadata(path, limit).map(|(content, _)| content)
}

fn read_tidy_lpm_json(
    project_dir: &Path,
) -> Result<Option<lpm_runner::lpm_json::LpmJsonConfig>, LpmError> {
    let content = match read_tidy_text(
        &project_dir.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok(content) => content,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    lpm_runner::lpm_json::parse_lpm_json_in(project_dir, lpm_common::strip_utf8_bom_str(&content))
        .map(Some)
        .map_err(LpmError::Task)
}

fn tidy_io_error(action: &str, path: &Path, source: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        source.kind(),
        format!("failed to {action} at {}: {source}", path.display()),
    )
}

async fn apply_fix(
    client: &RegistryClient,
    project_dir: &Path,
    manifest_path: &Path,
    original_manifest: &[u8],
    manifest: &mut Value,
    analysis: &Analysis,
    json_output: bool,
) -> Result<
    (
        Vec<RemovedDependency>,
        crate::commands::install::FirewallBypassRecord,
        crate::commands::install::InstallCompletion,
    ),
    LpmError,
> {
    let fixable: Vec<&UnusedDependency> = analysis
        .unused
        .iter()
        .filter(|dependency| dependency.fixable)
        .collect();
    if fixable.is_empty() {
        return Ok((
            Vec::new(),
            crate::commands::install::FirewallBypassRecord::default(),
            crate::commands::install::InstallCompletion::confirmed(),
        ));
    }

    let project_dirs = [project_dir.to_path_buf()];
    let mutation = async {
        let lockfile_path =
            crate::commands::install::workspace_lockfile::active_lockfile_path(project_dir);
        let lockfile_binary_path = lockfile_path.with_extension("lockb");
        let install_hash_path = project_dir.join(".lpm").join("install-hash");
        let transaction =
            crate::manifest_tx::ManifestTransaction::snapshot_install_state_if_unchanged(
                &[(manifest_path, original_manifest)],
                &[lockfile_path.as_path(), lockfile_binary_path.as_path()],
                &[install_hash_path.as_path()],
            )
            .map_err(|error| {
                LpmError::ProjectFile(format!(
                    "package.json changed while tidy was analyzing the project; no changes were applied: {error}"
                ))
            })?;

        let removed = remove_unused_from_manifest(manifest, &fixable);
        let original_text = String::from_utf8_lossy(original_manifest);
        let updated = lpm_common::json_edit::format_json_like_original(&original_text, manifest)
            .map_err(|error| LpmError::PackageJson(error.to_string()))?;
        write_file_atomic(manifest_path, updated).map_err(LpmError::Io)?;

        let (firewall_bypassed, completion) =
            reconcile_install(client, project_dir, json_output).await?;
        let removed_names = removed
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>();
        crate::commands::uninstall::cleanup_removed_packages(
            project_dir,
            &removed_names,
            &HashMap::new(),
        )?;
        crate::commands::install::workspace_lockfile::commit_manifest_transaction(transaction);
        Ok((removed, firewall_bypassed, completion))
    };
    crate::commands::install::scope_lockfile_libc_verification(
        client,
        json_output,
        crate::commands::install::workspace_lockfile::scope_workspace_mutation_if_present(
            project_dir,
            &project_dirs,
            mutation,
        ),
    )
    .await
}

fn remove_unused_from_manifest(
    manifest: &mut Value,
    fixable: &[&UnusedDependency],
) -> Vec<RemovedDependency> {
    let mut by_section: BTreeMap<&'static str, BTreeSet<&str>> = BTreeMap::new();
    for dependency in fixable {
        by_section
            .entry(dependency.section)
            .or_default()
            .insert(dependency.name.as_str());
    }

    let mut removed = Vec::new();
    for section in DEPENDENCY_SECTIONS.iter().filter(|section| section.fixable) {
        let Some(names) = by_section.get(section.label) else {
            continue;
        };
        let Some(section_value) = manifest.get_mut(section.key) else {
            continue;
        };
        let Some(entries) = section_value.as_object_mut() else {
            continue;
        };

        for name in names {
            if let Some(spec) = entries
                .shift_remove(*name)
                .and_then(|value| value.as_str().map(str::to_owned))
            {
                removed.push(RemovedDependency {
                    name: (*name).to_string(),
                    section: section.label,
                    spec,
                });
            }
        }
    }

    remove_empty_dependency_sections(manifest);
    removed.sort_by(|a, b| a.section.cmp(b.section).then_with(|| a.name.cmp(&b.name)));
    removed
}

fn remove_empty_dependency_sections(manifest: &mut Value) {
    let Some(object) = manifest.as_object_mut() else {
        return;
    };
    for section in DEPENDENCY_SECTIONS.iter().filter(|section| section.fixable) {
        if object
            .get(section.key)
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty)
        {
            object.shift_remove(section.key);
        }
    }
}

/// Reinstalls after `--fix`, returning what LPM Firewall bypass rules let
/// through for the report, and the finished install.
async fn reconcile_install(
    client: &RegistryClient,
    project_dir: &Path,
    json_output: bool,
) -> Result<
    (
        crate::commands::install::FirewallBypassRecord,
        crate::commands::install::InstallCompletion,
    ),
    LpmError,
> {
    let firewall_bypass_report =
        std::sync::Arc::new(crate::commands::install::FirewallBypassReport::default());
    let completion = crate::commands::install::run_with_options_with_lpm_root(
        client,
        project_dir,
        json_output,
        false,
        FrozenLockfileMode::Never,
        false,
        false,
        false,
        false,
        None,
        None,
        crate::lpm_skills_config::LpmSkillsPreference::Disabled,
        true,
        false,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        crate::provenance_fetch::DriftIgnorePolicy::default(),
        crate::provenance_fetch::resolve_verify_policy_no_cli(),
        InstallOmitPolicy::default(),
        false,
        false,
        false,
        false,
        false,
        &[],
        !json_output,
        false,
        Some(
            crate::commands::install::InstallCallerContext::reporting_firewall_bypasses(
                std::sync::Arc::clone(&firewall_bypass_report),
            ),
        ),
        lpm_common::LpmRoot::from_env()?,
    )
    .await?;
    Ok((firewall_bypass_report.take(), completion))
}

#[derive(Default)]
struct RawTidyConfig {
    has_tidy_section: bool,
    ignore_unused: Option<Vec<CompiledPattern>>,
    ignore_phantom: Option<Vec<CompiledPattern>>,
    ignore_paths: Option<Vec<CompiledPattern>>,
}

impl TidyConfig {
    fn load(project_dir: &Path) -> Result<Self, LpmError> {
        let path = project_dir.join("lpm.toml");
        let mut member = Self::load_raw_from_file(&path)?;
        let mut ignore_paths_prefix = None;
        if let Ok(Some(ws)) = crate::workspace_discovery_cache::find_project_workspace(project_dir)
            && ws.declared
            && !lpm_workspace::is_same_directory(&ws.root, project_dir)
        {
            if member.has_tidy_section {
                lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(&path, &ws.root);
            }
            let root = Self::load_raw_from_file(&ws.root.join("lpm.toml"))?;
            if member.ignore_unused.is_none() {
                member.ignore_unused = root.ignore_unused;
            }
            if member.ignore_phantom.is_none() {
                member.ignore_phantom = root.ignore_phantom;
            }
            if member.ignore_paths.is_none() && root.ignore_paths.is_some() {
                member.ignore_paths = root.ignore_paths;
                let ws_canon = ws.root.canonicalize().unwrap_or_else(|_| ws.root.clone());
                let proj_canon = project_dir
                    .canonicalize()
                    .unwrap_or_else(|_| project_dir.to_path_buf());
                if let Ok(rel) = proj_canon.strip_prefix(&ws_canon) {
                    let posix = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if !posix.is_empty() {
                        ignore_paths_prefix = Some(posix);
                    }
                }
            }
        }
        Ok(Self {
            ignore_unused: member.ignore_unused.unwrap_or_default(),
            ignore_phantom: member.ignore_phantom.unwrap_or_default(),
            ignore_paths: member.ignore_paths.unwrap_or_default(),
            ignore_paths_prefix,
        })
    }

    fn load_raw_from_file(path: &Path) -> Result<RawTidyConfig, LpmError> {
        let Some(root_table) = lpm_cli_config::project_config::load_project_toml_table(path)?
        else {
            return Ok(RawTidyConfig::default());
        };
        let Some(tidy) = root_table.get("tidy") else {
            return Ok(RawTidyConfig::default());
        };
        let table = tidy.as_table().ok_or_else(|| {
            LpmError::Config(format!(
                "invalid [tidy] configuration in {}: expected a table",
                path.display()
            ))
        })?;

        Ok(RawTidyConfig {
            has_tidy_section: true,
            ignore_unused: table
                .contains_key("ignore-unused")
                .then(|| read_pattern_list(table, "ignore-unused", path))
                .transpose()?,
            ignore_phantom: table
                .contains_key("ignore-phantom")
                .then(|| read_pattern_list(table, "ignore-phantom", path))
                .transpose()?,
            ignore_paths: table
                .contains_key("ignore-paths")
                .then(|| read_pattern_list(table, "ignore-paths", path))
                .transpose()?,
        })
    }

    fn match_unused(&self, name: &str) -> Option<&str> {
        self.ignore_unused
            .iter()
            .find(|pattern| pattern.matches(name))
            .map(|pattern| pattern.raw.as_str())
    }

    fn match_phantom(&self, name: &str) -> Option<&str> {
        self.ignore_phantom
            .iter()
            .find(|pattern| pattern.matches(name))
            .map(|pattern| pattern.raw.as_str())
    }

    /// Whether `ignore-paths` names `path`, relative to the package.
    fn matches_path(&self, path: &Path, is_directory: bool) -> bool {
        let raw = path.to_string_lossy();
        let member_rel: Cow<'_, str> = if raw.contains('\\') {
            Cow::Owned(raw.replace('\\', "/"))
        } else {
            raw
        };
        let rel: Cow<'_, str> = match self.ignore_paths_prefix.as_deref() {
            Some(prefix) if !prefix.is_empty() => Cow::Owned(format!("{prefix}/{member_rel}")),
            _ => member_rel,
        };
        self.match_path(&rel).is_some()
            || (is_directory && self.match_path(&format!("{rel}/")).is_some())
    }

    /// Whether `ignore-paths` leaves out the file at `path` or a directory it
    /// is in.
    fn ignores_path(&self, path: &Path) -> bool {
        self.matches_path(path, false)
            || path
                .ancestors()
                .skip(1)
                .filter(|directory| !directory.as_os_str().is_empty())
                .any(|directory| self.matches_path(directory, true))
    }

    fn match_path(&self, rel_path: &str) -> Option<&str> {
        self.ignore_paths
            .iter()
            .find(|pattern| pattern.matches(rel_path))
            .map(|pattern| pattern.raw.as_str())
    }
}

fn read_pattern_list(
    table: &toml::value::Table,
    key: &str,
    path: &Path,
) -> Result<Vec<CompiledPattern>, LpmError> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let values = match value {
        toml::Value::String(raw) => vec![raw.clone()],
        toml::Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or_else(|| {
                    LpmError::Config(format!(
                        "[tidy] {key} in {} must contain only strings",
                        path.display()
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(LpmError::Config(format!(
                "[tidy] {key} in {} must be a string or array of strings",
                path.display()
            )));
        }
    };

    values
        .into_iter()
        .map(|raw| CompiledPattern::new(raw, path, key))
        .collect()
}

fn print_human_report(report: &TidyReport) {
    if report.unused.is_empty() && report.phantoms.is_empty() {
        if report.removed.is_empty() {
            install_ui::done("package.json is tidy");
        } else {
            install_ui::done_untrusted(&format!(
                "Removed {} unused dependency declaration(s)",
                report.removed.len()
            ));
        }
        return;
    }

    if !report.removed.is_empty() {
        install_ui::done_untrusted(&format!(
            "Removed {} unused dependency declaration(s)",
            report.removed.len()
        ));
        for removed in &report.removed {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  - {} {}",
                install_ui::cyan(&removed.name),
                install_ui::dim(&format!("{} {}", removed.section, removed.spec))
            ));
        }
    }

    if !report.unused.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{} unused dependency declaration(s)",
            report.unused.len()
        ));
        for dependency in &report.unused {
            let fix = if dependency.fixable {
                "fixable"
            } else {
                "report-only"
            };
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  - {} {}",
                install_ui::cyan(&dependency.name),
                install_ui::dim(&format!("{} {} {fix}", dependency.section, dependency.spec))
            ));
        }
    }

    if !report.phantoms.is_empty() {
        let (commands, imports): (Vec<_>, Vec<_>) = report
            .phantoms
            .iter()
            .partition(|phantom| phantom.command.is_some());
        if !imports.is_empty() {
            install_ui::warn_untrusted(&format!("{} phantom import(s)", imports.len()));
        }
        for phantom in imports {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  - {} {}",
                install_ui::cyan(&phantom.name),
                install_ui::dim(&format!("{}:{}", phantom.file, phantom.line))
            ));
            if let Some(via) = &phantom.available_via {
                install_ui::detail_line(crate::install_ui::terminal_line!(
                    "    {}",
                    install_ui::dim(via)
                ));
            }
        }
        if !commands.is_empty() {
            install_ui::warn_untrusted(&format!(
                "{} package(s) that scripts run without declaring",
                commands.len()
            ));
        }
        for phantom in commands {
            install_ui::detail_line(crate::install_ui::terminal_line!(
                "  - {} {}",
                install_ui::cyan(&phantom.name),
                install_ui::dim(&format!(
                    "for `{}` at {}:{}",
                    phantom.command.as_deref().unwrap_or_default(),
                    phantom.file,
                    phantom.line
                ))
            ));
        }
    }

    if !report.ignored.is_empty() {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} ignored by lpm.toml [tidy]",
            install_ui::dim(&report.ignored.len().to_string())
        ));
    }
}

fn relative_display(project_dir: &Path, path: &Path) -> String {
    path.strip_prefix(project_dir)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tokenize_script_extracts_commands_around_shell_operators() {
        let tokens: BTreeSet<String> = tokenize_script("NODE_ENV=test tsc -p . && vite build")
            .into_iter()
            .filter(|token| !token_is_assignment(token))
            .collect();

        assert!(tokens.contains("tsc"));
        assert!(tokens.contains("vite"));
    }

    #[test]
    fn type_package_mapping_handles_scoped_runtime_packages() {
        assert_eq!(
            lpm_ast::definitely_typed_package_name("@scope/pkg").as_deref(),
            Some("@types/scope__pkg")
        );
    }

    #[test]
    fn import_usage_counts_declared_buffer_polyfill_as_used_for_bare_buffer_import() {
        let declared = [DeclaredDependency {
            name: "buffer".to_string(),
            section: DEPENDENCY_SECTIONS[0],
            spec: "^6.0.3".to_string(),
        }];
        let usage = ImportUsage::from_imports(vec![source_import("buffer", 1, false)], &declared);
        assert!(
            usage.used_packages.contains("buffer"),
            "declared buffer polyfill must be counted as used so `lpm tidy --fix` does not remove it"
        );
    }

    #[test]
    fn fallback_bin_names_include_common_typescript_binary() {
        assert!(fallback_bin_names("typescript").contains("tsc"));
    }

    fn source_import(specifier: &str, line: usize, type_reference: bool) -> SourceImport {
        SourceImport {
            specifier: specifier.to_string(),
            file: Arc::from(Path::new("src/app.ts")),
            line,
            package_name: crate::intelligence::extract_package_name(specifier),
            type_reference,
            type_only: false,
            plugin_hint: false,
        }
    }

    #[test]
    fn import_usage_keeps_an_npm_subpath_that_shares_a_line_with_its_builtin() {
        let usage = ImportUsage::from_imports(
            vec![
                source_import("process", 1, false),
                source_import("process/browser", 1, false),
            ],
            &[],
        );
        assert!(usage.uses_node_builtin);
        assert!(usage.used_packages.contains("process"));
        assert_eq!(
            usage.imports_by_package["process"].first.specifier,
            "process/browser"
        );
        assert_eq!(usage.imports_by_package["process"].count, 1);
    }

    #[test]
    fn import_usage_counts_distinct_lines_and_preserves_first_occurrence() {
        let file_a: Arc<Path> = Arc::from(Path::new("src/a.ts"));
        let file_b: Arc<Path> = Arc::from(Path::new("src/b.ts"));
        let usage = ImportUsage::from_imports(
            vec![
                SourceImport {
                    specifier: "lodash/map".to_string(),
                    file: Arc::clone(&file_a),
                    line: 3,
                    package_name: Some("lodash".to_string()),
                    type_reference: false,
                    type_only: false,
                    plugin_hint: false,
                },
                SourceImport {
                    specifier: "lodash/filter".to_string(),
                    file: Arc::clone(&file_a),
                    line: 3,
                    package_name: Some("lodash".to_string()),
                    type_reference: false,
                    type_only: false,
                    plugin_hint: false,
                },
                SourceImport {
                    specifier: "lodash/reduce".to_string(),
                    file: Arc::clone(&file_a),
                    line: 8,
                    package_name: Some("lodash".to_string()),
                    type_reference: false,
                    type_only: false,
                    plugin_hint: false,
                },
                SourceImport {
                    specifier: "lodash".to_string(),
                    file: Arc::clone(&file_b),
                    line: 1,
                    package_name: Some("lodash".to_string()),
                    type_reference: false,
                    type_only: false,
                    plugin_hint: false,
                },
            ],
            &[],
        );
        let summary = &usage.imports_by_package["lodash"];
        assert_eq!(summary.first.file.as_ref(), Path::new("src/a.ts"));
        assert_eq!(summary.first.line, 3);
        assert_eq!(summary.first.specifier, "lodash/map");
        assert_eq!(summary.count, 3);
    }

    #[test]
    fn import_usage_counts_a_type_reference_to_a_builtin_name_as_its_types_package() {
        let declared = [DeclaredDependency {
            name: "@types/events".to_string(),
            section: DEPENDENCY_SECTIONS[1],
            spec: "3.0.0".to_string(),
        }];
        let usage = ImportUsage::from_imports(vec![source_import("events", 1, true)], &declared);
        assert!(usage.used_packages.contains("@types/events"));
    }

    #[test]
    fn config_dependency_usage_counts_only_whole_names() {
        let dependencies = [
            DeclaredDependency {
                name: "foo".to_string(),
                section: DEPENDENCY_SECTIONS[0],
                spec: "1.0.0".to_string(),
            },
            DeclaredDependency {
                name: "foobar".to_string(),
                section: DEPENDENCY_SECTIONS[0],
                spec: "1.0.0".to_string(),
            },
            DeclaredDependency {
                name: "@scope/plugin".to_string(),
                section: DEPENDENCY_SECTIONS[1],
                spec: "1.0.0".to_string(),
            },
        ];

        let usage = config_dependency_usage(&dependencies, "use foobar and plugin").unwrap();
        assert_eq!(usage, vec![false, true, false]);

        let usage = config_dependency_usage(&dependencies, r#"["foo", "@scope/plugin"]"#).unwrap();
        assert_eq!(usage, vec![true, false, true]);
    }

    #[test]
    fn resolved_removals_update_analysis_without_discarding_unchanged_evidence() {
        let mut analysis = Analysis {
            warnings: Vec::new(),
            unused: vec![
                UnusedDependency {
                    name: "removed".to_string(),
                    section: "dependencies",
                    spec: "1.0.0".to_string(),
                    fixable: true,
                    reason: String::new(),
                },
                UnusedDependency {
                    name: "peer-contract".to_string(),
                    section: "peerDependencies",
                    spec: "1.0.0".to_string(),
                    fixable: false,
                    reason: String::new(),
                },
            ],
            phantoms: vec![PhantomDependency {
                name: "phantom".to_string(),
                file: "src/index.js".to_string(),
                line: 1,
                import_count: 1,
                available_via: None,
                command: None,
            }],
            ignored: vec![IgnoredFinding {
                kind: "unused",
                name: "ignored".to_string(),
                reason: String::new(),
            }],
            declared_count: 3,
            imported_count: 1,
        };

        analysis.remove_findings_resolved_by(&[RemovedDependency {
            name: "removed".to_string(),
            section: "dependencies",
            spec: "1.0.0".to_string(),
        }]);

        assert_eq!(analysis.declared_count, 2);
        assert_eq!(analysis.unused.len(), 1);
        assert_eq!(analysis.unused[0].name, "peer-contract");
        assert_eq!(analysis.phantoms.len(), 1);
        assert_eq!(analysis.ignored.len(), 1);
        assert_eq!(analysis.imported_count, 1);
    }

    #[test]
    fn string_bin_manifest_uses_package_name_as_command() {
        let bins = parse_installed_bin_names(r#"{ "bin": "cli.js" }"#, "@scope/tool")
            .expect("valid manifest JSON should parse")
            .expect("string bin should produce command names");

        assert!(bins.contains("tool"));
        assert!(!bins.contains("cli.js"));
    }

    #[test]
    fn object_bin_manifest_extracts_all_keys_and_rejects_malformed_json() {
        let bins = parse_installed_bin_names(
            "\u{feff}{\"name\":\"ts\",\"bin\":{\"tsc\":\"./bin/tsc\",\"tsserver\":\"./bin/tsserver\"},\"dependencies\":{\"a\":\"1.0.0\"}}",
            "typescript",
        )
        .expect("valid manifest JSON should parse")
        .expect("object bin should extract command names");
        assert_eq!(
            bins,
            BTreeSet::from(["tsc".to_string(), "tsserver".to_string()])
        );

        let no_bin = parse_installed_bin_names(r#"{"name":"plain","version":"1.0.0"}"#, "plain")
            .expect("valid manifest without bin should parse");
        assert!(no_bin.is_none());

        assert!(
            parse_installed_bin_names(r#"{"name":"broken""#, "broken").is_err(),
            "malformed installed package.json must still fail closed"
        );
    }

    #[test]
    fn remove_unused_from_manifest_drops_empty_fixable_sections() {
        let mut manifest = json!({
            "dependencies": { "unused": "^1.0.0" },
            "peerDependencies": { "react": "^18.0.0" }
        });
        let unused = UnusedDependency {
            name: "unused".to_string(),
            section: "dependencies",
            spec: "^1.0.0".to_string(),
            fixable: true,
            reason: String::new(),
        };

        let removed = remove_unused_from_manifest(&mut manifest, &[&unused]);

        assert_eq!(removed.len(), 1);
        assert!(manifest.get("dependencies").is_none());
        assert!(manifest.get("peerDependencies").is_some());
    }

    #[test]
    fn projected_tidy_manifest_parsers_reject_lone_surrogates_in_ignored_fields() {
        assert!(
            parse_installed_bin_names(r#"{"bin":"cli.js","description":"\uD800"}"#, "pkg").is_err(),
            "installed bin parser must reject lone surrogates in ignored fields"
        );
        assert!(
            serde_json::from_str::<WorkspaceNameManifest>(
                r#"{"name":"ws-pkg","description":"\uD800"}"#
            )
            .is_err(),
            "workspace name parser must reject lone surrogates in ignored fields"
        );
    }

    #[test]
    fn inherited_root_tidy_ignore_paths_match_relative_to_workspace_root() {
        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("packages").join("app");
        std::fs::create_dir_all(member.join("scripts")).unwrap();
        std::fs::create_dir_all(member.join("gen")).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"ws-root","private":true,"workspaces":["packages/*"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("lpm.toml"),
            "[tidy]\nignore-paths = [\"scripts/**\", \"packages/app/gen/**\"]\n",
        )
        .unwrap();
        let member_manifest = json!({
            "name": "@ws/app",
            "version": "1.0.0",
            "dependencies": {
                "used-in-scripts": "^1.0.0",
                "only-in-gen": "^1.0.0"
            }
        });
        std::fs::write(member.join("package.json"), member_manifest.to_string()).unwrap();
        std::fs::write(member.join("scripts/b.ts"), "import 'used-in-scripts';\n").unwrap();
        std::fs::write(member.join("gen/g.ts"), "import 'only-in-gen';\n").unwrap();

        let config = TidyConfig::load(&member).unwrap();
        let (imports, _) = filtered_imports(&member, &member_manifest, &config, None).unwrap();
        let specifiers: BTreeSet<&str> = imports
            .iter()
            .filter_map(|i| i.package_name.as_deref())
            .collect();
        assert!(
            specifiers.contains("used-in-scripts"),
            "root scripts/** must NOT ignore packages/app/scripts/b.ts; got {specifiers:?}"
        );
        assert!(
            !specifiers.contains("only-in-gen"),
            "root packages/app/gen/** MUST ignore packages/app/gen/g.ts; got {specifiers:?}"
        );
    }

    #[test]
    fn plugin_hints_mark_declared_deps_used_without_reporting_phantoms_or_node_builtins() {
        let declared = [DeclaredDependency {
            name: "pino-pretty".to_string(),
            section: DEPENDENCY_SECTIONS[0],
            spec: "^11.0.0".to_string(),
        }];
        let hint = |specifier: &str, line: usize| SourceImport {
            specifier: specifier.to_string(),
            file: Arc::from(Path::new("src/server.ts")),
            line,
            package_name: crate::intelligence::extract_package_name(specifier),
            type_reference: false,
            type_only: false,
            plugin_hint: true,
        };

        let usage = ImportUsage::from_imports(
            vec![
                hint("pino-pretty", 1),
                hint("undeclared-engine", 2),
                hint("fs", 3),
            ],
            &declared,
        );

        assert!(
            usage.used_packages.contains("pino-pretty"),
            "declared plugin hint should be marked used"
        );
        assert!(
            !usage.used_packages.contains("undeclared-engine"),
            "undeclared plugin hint must not be added to used_packages"
        );
        assert!(
            usage.imports_by_package.is_empty(),
            "plugin hints must never populate imports_by_package (phantom deps): {:?}",
            usage.imports_by_package.keys().collect::<Vec<_>>()
        );
        assert!(
            !usage.uses_node_builtin,
            "plugin hint matching a Node builtin name must not trigger @types/node usage"
        );
    }

    #[test]
    fn filtered_imports_discovers_undeclared_imports_in_script_referenced_build_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("build")).unwrap();
        std::fs::create_dir_all(dir.path().join("dist")).unwrap();
        std::fs::write(
            dir.path().join("build/b.mjs"),
            "import etag from 'etag';\nconsole.log(etag);\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("build/other-generated.mjs"),
            "import sibling from 'sibling-generated';\nconsole.log(sibling);\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("dist/bundle.js"),
            "import hidden from 'generated-only';\nconsole.log(hidden);\n",
        )
        .unwrap();
        let mut huge_bundle = String::from("import 'huge-bundle-dep';\n");
        huge_bundle.push_str(&"//".repeat(1_200_000));
        std::fs::write(dir.path().join("dist/server.js"), huge_bundle).unwrap();
        std::fs::write(dir.path().join(".gitignore"), "dist/\n").unwrap();
        let manifest = serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {
                "huge-bundle-dep": "^1.0.0"
            },
            "scripts": {
                "build": "node build/b.mjs",
                "start": "node dist/server.js"
            }
        });
        let manifest_text = manifest.to_string();
        let analysis = analyze_project(
            dir.path(),
            &manifest,
            &manifest_text,
            &TidyConfig::default(),
            false,
        )
        .unwrap();
        let phantom_pkgs: BTreeSet<&str> =
            analysis.phantoms.iter().map(|p| p.name.as_str()).collect();
        assert!(
            phantom_pkgs.contains("etag"),
            "tidy must scan build/b.mjs: {phantom_pkgs:?}"
        );
        assert!(
            !phantom_pkgs.contains("sibling-generated"),
            "tidy must not scan unreferenced sibling files in build/: {phantom_pkgs:?}"
        );
        assert!(
            !phantom_pkgs.contains("generated-only"),
            "tidy must still skip unreferenced dist/ outputs: {phantom_pkgs:?}"
        );
        assert!(
            analysis.unused.is_empty(),
            "dependency exclusively imported by gitignored >2 MiB dist/server.js must count as used in tidy check: {:?}",
            analysis.unused
        );
        assert!(
            analysis
                .warnings
                .iter()
                .any(|w| w.contains("dist/server.js") && w.contains("size limit")),
            "expected oversized bundle warning in tidy check: {:?}",
            analysis.warnings
        );

        // When nothing is unused, `tidy --fix` must succeed cleanly instead of crashing with an IO error.
        let fix_ok = analyze_project(
            dir.path(),
            &manifest,
            &manifest_text,
            &TidyConfig::default(),
            true,
        )
        .unwrap();
        assert!(fix_ok.unused.is_empty());

        // When the only unused entries are report-only `peerDependencies` or entries
        // matched by `[tidy] ignore-unused`, `tidy --fix` has nothing to delete and
        // must succeed cleanly even alongside an oversized script bundle.
        let manifest_non_fixable = serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {
                "huge-bundle-dep": "^1.0.0",
                "ignored-unused": "^1.0.0"
            },
            "peerDependencies": {
                "react": "^19.0.0"
            },
            "scripts": {
                "build": "node build/b.mjs",
                "start": "node dist/server.js"
            }
        });
        let manifest_non_fixable_text = manifest_non_fixable.to_string();
        let config_with_ignore = TidyConfig {
            ignore_unused: vec![
                CompiledPattern::new(
                    "ignored-unused".to_string(),
                    &dir.path().join("lpm.toml"),
                    "ignore-unused",
                )
                .unwrap(),
            ],
            ..TidyConfig::default()
        };
        let fix_non_fixable = analyze_project(
            dir.path(),
            &manifest_non_fixable,
            &manifest_non_fixable_text,
            &config_with_ignore,
            true,
        )
        .unwrap();
        assert!(
            fix_non_fixable.unused.iter().all(|dep| !dep.fixable),
            "only report-only peerDependencies should remain: {:?}",
            fix_non_fixable.unused
        );
        assert!(
            fix_non_fixable
                .ignored
                .iter()
                .any(|item| item.name == "ignored-unused"),
            "ignored-unused should be recorded as ignored"
        );

        // When a dependency looks unused alongside an oversized script bundle, `tidy --fix`
        // must refuse safely with a Tidy error and ignore-paths guidance.
        let manifest_with_unused = serde_json::json!({
            "name": "demo",
            "version": "1.0.0",
            "dependencies": {
                "huge-bundle-dep": "^1.0.0",
                "maybe-unused": "^1.0.0"
            },
            "scripts": {
                "build": "node build/b.mjs",
                "start": "node dist/server.js"
            }
        });
        let manifest_with_unused_text = manifest_with_unused.to_string();
        let fix_err = match analyze_project(
            dir.path(),
            &manifest_with_unused,
            &manifest_with_unused_text,
            &TidyConfig::default(),
            true,
        ) {
            Ok(_) => panic!(
                "tidy --fix must refuse to delete seemingly unused deps when a script bundle exceeds the scan limit"
            ),
            Err(err) => err,
        };
        assert!(
            fix_err.to_string().contains("ignore-paths")
                && fix_err.to_string().contains("dist/server.js"),
            "tidy --fix refusal must guide ignore-paths for dist/server.js: {fix_err}"
        );
    }
}
