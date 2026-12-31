use crate::commands::add::shadcn::fetch::redact_url_for_storage;
use crate::commands::add::shadcn::schema::{RegistryCssVars, RegistryItemType, RegistryTailwind};
use crate::commands::add::slots::load_tsconfig_paths;
use crate::commands::init::{FileWriteStatus, InitOptions};
use crate::install_ui;
use crate::manifest_tx::ManifestTransaction;
use lpm_common::{LpmError, sanitize_terminal_inline};
use lpm_registry::RegistryClient;
use lpm_source_config::{FileSlot, SourceConfig, TemplateFile};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{IsTerminal, Write};
use std::path::Path;
use url::Url;

const MAX_REGISTRY_JSON_BYTES: u64 = 10 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 512 * 1024;
const MAX_MANIFEST_ITEMS: usize = 5_000;
const MAX_IMPORTED_ITEMS: usize = 1_000;
const MAX_GENERATED_RULES: usize = 5_000;
const MAX_RAW_FILE_ENTRIES: usize = 50_000;
const MAX_WARNINGS: usize = 200;
const MAX_SUGGESTED_NAME_LEN: usize = 214;
const LPM_CONFIG_SCHEMA_URL: &str = "https://cli.lpm.dev/schemas/lpm.config.json";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadcnRegistryManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    include: Vec<serde_json::Value>,
    #[serde(default)]
    items: Vec<ShadcnRegistryManifestItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadcnRegistryManifestItem {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(rename = "type")]
    item_type: RegistryItemType,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    dev_dependencies: Vec<String>,
    #[serde(default)]
    registry_dependencies: Vec<String>,
    #[serde(default)]
    files: Vec<ShadcnRegistryManifestFile>,
    #[serde(default)]
    css_vars: Option<RegistryCssVars>,
    #[serde(default)]
    css: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    tailwind: Option<RegistryTailwind>,
    #[serde(default)]
    env_vars: BTreeMap<String, String>,
    #[serde(default)]
    docs: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadcnRegistryManifestFile {
    path: String,
    #[serde(rename = "type")]
    file_type: RegistryItemType,
    #[serde(default)]
    target: Option<String>,
}

struct ConvertedRegistry {
    config_value: serde_json::Value,
    items_imported: usize,
    items_skipped: usize,
    file_rules_generated: usize,
    warnings: Vec<String>,
    suggested_name: Option<String>,
    shipped_paths: BTreeSet<String>,
}

/// Generate `lpm.config.json` (and `package.json` if missing) from an existing
/// shadcn `registry.json` manifest.
pub(crate) async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    registry_arg: &Path,
    options: InitOptions<'_>,
) -> Result<(), LpmError> {
    let resolved_registry = if registry_arg.is_absolute() {
        registry_arg.to_path_buf()
    } else {
        project_dir.join(registry_arg)
    };
    let registry_raw = read_registry_json(&resolved_registry)?;
    let registry_trimmed = lpm_common::strip_utf8_bom_str(&registry_raw);
    let manifest: ShadcnRegistryManifest =
        serde_json::from_str(registry_trimmed).map_err(|error| {
            LpmError::SourcePackage(format!(
                "invalid shadcn registry.json at '{}': {error}",
                sanitize_terminal_inline(&resolved_registry.display().to_string())
            ))
        })?;

    let lpm_config_path = project_dir.join("lpm.config.json");
    let existing_lpm_config = inspect_lpm_config_target(&lpm_config_path, options.force)?;

    let pkg_json_path = project_dir.join("package.json");
    let pkg_json_exists = inspect_package_json_target(&pkg_json_path)?;

    if !pkg_json_exists && !options.yes && (options.json_output || !std::io::stdin().is_terminal())
    {
        return Err(LpmError::ConfirmationRequired {
            command: "lpm init --from-shadcn",
            change: "create package.json and lpm.config.json".into(),
            help: "Run in an interactive terminal or pass `--yes` (with optional `--name` and `--owner`) when `package.json` does not exist yet.",
            agent_command: None,
        });
    }

    let mut converted = convert_manifest(project_dir, &manifest)?;

    if pkg_json_exists {
        if options.name.is_some() || options.owner.is_some() || options.target.is_some() {
            push_bounded_warning(
                &mut converted.warnings,
                "existing package.json was kept unchanged; `--name`, `--owner`, `--lpm`, and `--npm` only apply when creating a new package.json".into(),
            );
        }
        check_existing_package_json_publishability(
            &pkg_json_path,
            &converted.shipped_paths,
            &mut converted.warnings,
        );
    }

    let lpm_config_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&converted.config_value)?
    );

    let new_pkg_json_content = if pkg_json_exists {
        None
    } else {
        let mut init_opts = options;
        init_opts.default_name = converted.suggested_name.as_deref();
        let target = crate::commands::init::resolve_init_target(&init_opts)?;
        let resolved_owner = if target == crate::commands::init::InitPackageTarget::Lpm
            && crate::commands::init::lpm_target_needs_owner_default(&init_opts)
        {
            Some(crate::commands::init::resolve_owner_default(client).await)
        } else {
            None
        };
        let answers = crate::commands::init::collect_init_answers(
            &init_opts,
            target,
            resolved_owner.as_deref(),
        )?;
        let package_manager = format!("lpm@{}", crate::build_version::version());
        let mut published_files = vec!["lpm.config.json".to_string()];
        for rel in &converted.shipped_paths {
            if rel != "lpm.config.json" {
                published_files.push(rel.clone());
            }
        }
        let mut pkg = serde_json::json!({
            "name": answers.name,
            "version": answers.version,
            "type": "module",
            "license": "MIT",
            "files": published_files,
            "packageManager": package_manager,
        });
        if !answers.description.is_empty() {
            pkg["description"] = serde_json::json!(answers.description);
        }
        Some((target, format!("{}\n", serde_json::to_string_pretty(&pkg)?)))
    };

    // Never silently inject LPM agent guidance into an existing project that
    // already has its own package.json; only write AGENTS.md when initializing
    // a new package manifest.
    let (agents_status, agents_update) = if options.write_agents && !pkg_json_exists {
        crate::commands::init::prepare_agents_snippet(project_dir)?
    } else {
        (FileWriteStatus::Skipped, None)
    };

    let lpm_config_status = if existing_lpm_config.is_some() {
        FileWriteStatus::Updated
    } else {
        FileWriteStatus::Created
    };
    let pkg_json_status = if new_pkg_json_content.is_some() {
        FileWriteStatus::Created
    } else {
        FileWriteStatus::Unchanged
    };

    let mut transaction = ManifestTransaction::snapshot_install_state(&[], &[], &[])?;
    write_lpm_config(
        &lpm_config_path,
        &lpm_config_text,
        existing_lpm_config,
        options.force,
        &mut transaction,
    )?;

    let mut lpm_json_status = FileWriteStatus::Skipped;
    if let Some((target, pkg_content)) = new_pkg_json_content {
        crate::commands::init::create_manifest(&pkg_json_path, &pkg_content, &mut transaction)?;
        if target == crate::commands::init::InitPackageTarget::Npm {
            lpm_json_status = crate::commands::init::ensure_npm_publish_config(
                project_dir,
                Some(&mut transaction),
            )?;
        }
    }
    if let Some(update) = agents_update {
        crate::commands::init::apply_agents_update(project_dir, update, &mut transaction)?;
    }
    transaction.commit();

    if options.json_output {
        let json = serde_json::json!({
            "success": true,
            "mode": "from_shadcn",
            "source_registry": resolved_registry.display().to_string(),
            "lpm_config_path": lpm_config_path.display().to_string(),
            "lpm_config_status": lpm_config_status.as_str(),
            "package_json_path": pkg_json_path.display().to_string(),
            "package_json_status": pkg_json_status.as_str(),
            "agents_path": crate::commands::init::agents_path_for_json(project_dir, agents_status),
            "agents_status": agents_status.as_str(),
            "lpm_json_path": crate::commands::init::lpm_json_path_for_json(project_dir, lpm_json_status),
            "lpm_json_status": lpm_json_status.as_str(),
            "items_imported": converted.items_imported,
            "items_skipped": converted.items_skipped,
            "file_rules_generated": converted.file_rules_generated,
            "warnings": converted.warnings,
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
    } else {
        install_ui::done_untrusted(&format!(
            "{} lpm.config.json",
            lpm_config_status.human_verb()
        ));
        if pkg_json_status == FileWriteStatus::Created {
            install_ui::done("Wrote package.json");
        } else {
            install_ui::done("Kept existing package.json");
        }
        if lpm_json_status != FileWriteStatus::Skipped {
            install_ui::done_untrusted(&format!("{} lpm.json", lpm_json_status.human_verb()));
        }
        if agents_status != FileWriteStatus::Skipped {
            install_ui::done_untrusted(&format!("{} AGENTS.md", agents_status.human_verb()));
        }
        for warning in &converted.warnings {
            crate::output::warn(&sanitize_terminal_inline(warning));
        }
        let items_str = converted.items_imported.to_string();
        let rules_str = converted.file_rules_generated.to_string();
        let reg_display = resolved_registry.display().to_string();
        let reg_str = sanitize_terminal_inline(&reg_display);
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Done · imported {} item(s) ({} file rule(s)) from {}",
            install_ui::cyan(&items_str),
            install_ui::cyan(&rules_str),
            install_ui::cyan(&reg_str)
        ));
    }

    Ok(())
}

fn push_bounded_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message);
    }
}

fn read_registry_json(path: &Path) -> Result<String, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() => {
            return Err(LpmError::ProjectFile(format!(
                "'{}' must be a regular file, not a symbolic link or directory",
                sanitize_terminal_inline(&path.display().to_string())
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(LpmError::ProjectFile(format!(
                "shadcn registry manifest not found at '{}'",
                sanitize_terminal_inline(&path.display().to_string())
            )));
        }
        Err(error) => return Err(error.into()),
    }
    lpm_common::read_text_file_capped_nofollow(path, MAX_REGISTRY_JSON_BYTES).map_err(|error| {
        LpmError::SourcePackage(format!(
            "failed to read shadcn registry manifest '{}': {error}",
            sanitize_terminal_inline(&path.display().to_string())
        ))
    })
}

fn inspect_lpm_config_target(path: &Path, force: bool) -> Result<Option<Vec<u8>>, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() => {
            Err(LpmError::ProjectFile(
                "lpm.config.json must be a regular file, not a symbolic link or directory".into(),
            ))
        }
        Ok(_) if !force => Err(LpmError::SourcePackage(
            "lpm.config.json already exists; re-run with `--force` to overwrite it".into(),
        )),
        Ok(_) => lpm_common::read_file_capped_unlinked(path, MAX_REGISTRY_JSON_BYTES)
            .map(|(bytes, _)| Some(bytes))
            .map_err(LpmError::from),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn inspect_package_json_target(path: &Path) -> Result<bool, LpmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if lpm_common::is_symlink_or_junction(&meta) || !meta.is_file() => {
            Err(LpmError::ProjectFile(
                "package.json must be a regular file, not a symbolic link or directory".into(),
            ))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn write_lpm_config(
    path: &Path,
    content: &str,
    existing_bytes: Option<Vec<u8>>,
    force: bool,
    transaction: &mut ManifestTransaction,
) -> Result<(), LpmError> {
    if !force || existing_bytes.is_none() {
        // Use no-clobber creation so a concurrently created lpm.config.json
        // is never overwritten or removed on rollback.
        return crate::commands::init::create_manifest(path, content, transaction);
    }

    let current = inspect_lpm_config_target(path, true)?;
    if current != existing_bytes {
        return Err(LpmError::ProjectFile(
            "lpm.config.json changed during initialization; retry the command".into(),
        ));
    }
    transaction.snapshot_optional_path_with_bytes(path, existing_bytes)?;
    transaction.restore_only_if_unchanged(path, content.as_bytes())?;
    lpm_common::write_file_atomic(path, content)?;
    Ok(())
}

fn check_existing_package_json_publishability(
    pkg_json_path: &Path,
    shipped_paths: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let Ok(raw) = lpm_common::read_text_file_capped_nofollow(
        pkg_json_path,
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) else {
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&raw))
    else {
        return;
    };
    if value.get("private").and_then(serde_json::Value::as_bool) == Some(true) {
        push_bounded_warning(
            warnings,
            "existing package.json has `\"private\": true`; remove it before running `lpm publish`"
                .into(),
        );
    }
    if let Some(files_arr) = value.get("files").and_then(serde_json::Value::as_array) {
        let entries: Vec<&str> = files_arr
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        let covers_path = |rel: &str| {
            entries.iter().any(|entry| {
                let norm = entry.trim().trim_start_matches("./").trim_end_matches('/');
                if norm.is_empty() || norm.starts_with('!') {
                    return false;
                }
                if norm.contains('*') {
                    return true;
                }
                rel == norm || rel.starts_with(&format!("{norm}/"))
            })
        };
        let mut missing_sample = Vec::new();
        if !covers_path("lpm.config.json") {
            missing_sample.push("lpm.config.json");
        }
        for path in shipped_paths {
            if !covers_path(path) {
                missing_sample.push(path.as_str());
                if missing_sample.len() >= 3 {
                    break;
                }
            }
        }
        if !missing_sample.is_empty() {
            push_bounded_warning(
                warnings,
                format!(
                    "existing package.json `files` array may exclude imported files (for example: {}); update `files` before running `lpm publish`",
                    missing_sample.join(", ")
                ),
            );
        }
    }
}

fn detect_root_import_alias(project_dir: &Path) -> Option<String> {
    let tsconfig = load_tsconfig_paths(project_dir, None)?;
    if tsconfig.base_url_invalid {
        return None;
    }
    let base_is_root = tsconfig
        .base_url
        .as_deref()
        .is_none_or(|b| b.as_os_str().is_empty() || b == Path::new("."));
    if !base_is_root {
        return None;
    }
    for (pattern, targets) in &tsconfig.paths {
        let Some(prefix) = pattern.strip_suffix('*') else {
            continue;
        };
        if prefix.is_empty() {
            continue;
        }
        let Some(Some(first_target)) = targets.first() else {
            continue;
        };
        let trimmed = first_target.trim();
        if trimmed == "./*" || trimmed == "*" {
            return Some(prefix.to_string());
        }
    }
    None
}

fn redact_external_dep_for_warning(raw: &str) -> String {
    if (raw.starts_with("http://") || raw.starts_with("https://"))
        && let Ok(url) = Url::parse(raw)
    {
        return redact_url_for_storage(&url);
    }
    sanitize_terminal_inline(raw).into_owned()
}

fn convert_manifest(
    project_dir: &Path,
    manifest: &ShadcnRegistryManifest,
) -> Result<ConvertedRegistry, LpmError> {
    if manifest.items.len() > MAX_MANIFEST_ITEMS {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry.json declares {} items, exceeding the {MAX_MANIFEST_ITEMS}-item import limit",
            manifest.items.len()
        )));
    }

    let project_canonical = std::fs::canonicalize(project_dir).map_err(LpmError::Io)?;
    let mut warnings = Vec::new();
    if !manifest.include.is_empty() {
        push_bounded_warning(
            &mut warnings,
            format!(
                "registry.json declares {} `include` entr(ies) which are not expanded automatically; import those manifests separately if needed",
                manifest.include.len()
            ),
        );
    }

    let mut imported_items: Vec<&ShadcnRegistryManifestItem> = Vec::new();
    let mut skipped_names: HashSet<&str> = HashSet::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut items_skipped = 0usize;

    for item in &manifest.items {
        let name = item.name.trim();
        if !is_valid_option_name(name) {
            return Err(LpmError::SourcePackage(format!(
                "shadcn registry item name '{}' is invalid (must be 1..=128 ASCII letters, digits, '.', '_', or '-')",
                sanitize_terminal_inline(name)
            )));
        }
        if !seen_names.insert(name.to_string()) {
            return Err(LpmError::SourcePackage(format!(
                "duplicate item name '{name}' in shadcn registry.json"
            )));
        }
        if item.item_type == RegistryItemType::Unknown {
            return Err(LpmError::SourcePackage(format!(
                "item '{name}' uses an unsupported shadcn registry item type"
            )));
        }
        if item.item_type.requires_shadcn_init() {
            items_skipped += 1;
            skipped_names.insert(name);
            push_bounded_warning(
                &mut warnings,
                format!(
                    "skipped item '{name}' (type '{}' requires `shadcn init` and is not imported into lpm.config.json)",
                    item.item_type.as_str()
                ),
            );
            continue;
        }
        imported_items.push(item);
    }

    if imported_items.is_empty() {
        return Err(LpmError::SourcePackage(
            "shadcn registry.json has no importable items".into(),
        ));
    }
    if imported_items.len() > MAX_IMPORTED_ITEMS {
        return Err(LpmError::SourcePackage(format!(
            "shadcn registry.json has {} importable items, exceeding the {MAX_IMPORTED_ITEMS}-option lpm.config.json limit",
            imported_items.len()
        )));
    }

    let imported_name_set: HashSet<&str> =
        imported_items.iter().map(|item| item.name.trim()).collect();

    let mut requires_graph: HashMap<&str, Vec<String>> = HashMap::new();
    let mut options_json: Vec<serde_json::Value> = Vec::with_capacity(imported_items.len());
    for item in &imported_items {
        let name = item.name.trim();
        let mut internal_requires: Vec<String> = Vec::new();
        let mut seen_req: HashSet<&str> = HashSet::new();
        let mut seen_external_warn: HashSet<String> = HashSet::new();
        for raw_dep in &item.registry_dependencies {
            let dep = raw_dep.trim();
            if dep.is_empty() {
                continue;
            }
            if dep == name {
                return Err(LpmError::SourcePackage(format!(
                    "circular registryDependencies detected in shadcn registry.json: {name} -> {name}"
                )));
            }
            if imported_name_set.contains(dep) {
                if seen_req.insert(dep) {
                    internal_requires.push(dep.to_string());
                }
            } else if skipped_names.contains(dep) {
                let warn_key = format!("skipped:{dep}");
                if seen_external_warn.insert(warn_key) {
                    push_bounded_warning(
                        &mut warnings,
                        format!(
                            "item '{name}' references skipped init-only item '{dep}'; include its styling manually if needed"
                        ),
                    );
                }
            } else {
                let redacted = redact_external_dep_for_warning(dep);
                if seen_external_warn.insert(redacted.clone()) {
                    push_bounded_warning(
                        &mut warnings,
                        format!(
                            "item '{name}' references external registryDependency '{redacted}'; include it manually or document it as a prerequisite"
                        ),
                    );
                }
            }
        }
        if item.css_vars.as_ref().is_some_and(|v| !v.is_empty())
            || !item.css.is_empty()
            || item.tailwind.as_ref().is_some_and(|t| !t.is_empty())
        {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "item '{name}' declares inline CSS/Tailwind rules; move shared CSS into a `styles`-slot file if consumers should receive it via `lpm add`"
                ),
            );
        }
        if !item.env_vars.is_empty() {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "item '{name}' declares envVars ({}); document required environment variables in your README",
                    item.env_vars
                        .keys()
                        .map(|k| sanitize_terminal_inline(k).into_owned())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
        }
        if item.docs.as_deref().is_some_and(|d| !d.trim().is_empty()) {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "item '{name}' declares `docs` notes which are not stored in lpm.config.json; add them to your README"
                ),
            );
        }

        requires_graph.insert(name, internal_requires.clone());

        let title = item
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != name && t.encode_utf16().count() <= 200);
        let mut opt_obj = serde_json::Map::new();
        opt_obj.insert("value".into(), serde_json::Value::String(name.to_string()));
        if let Some(label) = title {
            opt_obj.insert("label".into(), serde_json::Value::String(label.to_string()));
        }
        if !internal_requires.is_empty() {
            opt_obj.insert("requires".into(), serde_json::json!(internal_requires));
        }
        if opt_obj.len() == 1 {
            options_json.push(serde_json::Value::String(name.to_string()));
        } else {
            options_json.push(serde_json::Value::Object(opt_obj));
        }
    }

    detect_requires_cycle(&imported_items, &requires_graph)?;

    struct RawPlannedFile<'a> {
        item_name: &'a str,
        src: String,
        dest: String,
        slot: FileSlot,
        explicit_target: bool,
    }

    let mut per_item_files: Vec<RawPlannedFile<'_>> = Vec::new();
    let mut validated_src_cache: HashMap<String, String> = HashMap::new();
    let mut shipped_paths: BTreeSet<String> = BTreeSet::new();
    let mut items_with_direct_files: HashSet<&str> = HashSet::new();
    let mut raw_entry_count = 0usize;

    for item in &imported_items {
        let item_name = item.name.trim();
        for file in &item.files {
            raw_entry_count += 1;
            if raw_entry_count > MAX_RAW_FILE_ENTRIES {
                return Err(LpmError::SourcePackage(format!(
                    "shadcn registry.json declares more than {MAX_RAW_FILE_ENTRIES} file references"
                )));
            }
            if file.file_type == RegistryItemType::Unknown {
                return Err(LpmError::SourcePackage(format!(
                    "file '{}' in item '{item_name}' uses an unsupported shadcn file type",
                    sanitize_terminal_inline(&file.path)
                )));
            }
            if file.file_type.requires_shadcn_init() {
                push_bounded_warning(
                    &mut warnings,
                    format!(
                        "skipped file '{}' in item '{item_name}' (type '{}' requires `shadcn init`)",
                        sanitize_terminal_inline(&file.path),
                        file.file_type.as_str()
                    ),
                );
                continue;
            }
            let src = validate_and_normalize_source_file(
                project_dir,
                &project_canonical,
                item_name,
                &file.path,
                &mut validated_src_cache,
            )?;
            let (slot, dest, explicit_target) =
                map_shadcn_file_to_slot_and_dest(item_name, file, &src)?;
            shipped_paths.insert(src.clone());
            items_with_direct_files.insert(item_name);
            per_item_files.push(RawPlannedFile {
                item_name,
                src,
                dest,
                slot,
                explicit_target,
            });
        }
    }

    // Verify every imported item delivers at least one file directly or via
    // transitive `requires`; `lpm add` fails with "no files to install" otherwise.
    for item in &imported_items {
        let name = item.name.trim();
        if !item_delivers_any_file(name, &items_with_direct_files, &requires_graph) {
            return Err(LpmError::SourcePackage(format!(
                "item '{name}' delivers no files directly or via `registryDependencies`; add at least one file or remove it from registry.json"
            )));
        }
    }

    // Detect explicit `target` collisions across different `src` files up front
    // so author-specified routes are never silently discarded.
    let mut explicit_target_owners: HashMap<String, (&str, &str)> = HashMap::new();
    for entry in &per_item_files {
        if !entry.explicit_target {
            continue;
        }
        let eff = effective_default_dest(entry.slot, &entry.dest);
        if let Some(&(prev_item, prev_src)) = explicit_target_owners.get(&eff) {
            if prev_src != entry.src {
                return Err(LpmError::SourcePackage(format!(
                    "conflicting explicit target '{}' between item '{prev_item}' ('{prev_src}') and item '{}' ('{}'); lpm.config.json requires unique destinations",
                    entry.dest, entry.item_name, entry.src
                )));
            }
        } else {
            explicit_target_owners.insert(eff, (entry.item_name, entry.src.as_str()));
        }
    }

    // Iteratively disambiguate non-explicit destination collisions across slots
    // using the same Unicode-lowercased default slot path that `lpm publish`
    // enforces.
    for _ in 0..4 {
        let mut eff_to_srcs: HashMap<String, HashSet<String>> = HashMap::new();
        for entry in &per_item_files {
            eff_to_srcs
                .entry(effective_default_dest(entry.slot, &entry.dest))
                .or_default()
                .insert(entry.src.clone());
        }
        let mut changed = false;
        for entry in &mut per_item_files {
            let eff = effective_default_dest(entry.slot, &entry.dest);
            if eff_to_srcs.get(&eff).is_some_and(|srcs| srcs.len() > 1) {
                if entry.explicit_target {
                    return Err(LpmError::SourcePackage(format!(
                        "explicit target '{}' in item '{}' collides with another file at '{eff}'",
                        entry.dest, entry.item_name
                    )));
                }
                if entry.dest != entry.src {
                    push_bounded_warning(
                        &mut warnings,
                        format!(
                            "disambiguated colliding destination '{}' for '{}' in item '{}' by keeping source path '{}'",
                            entry.dest, entry.src, entry.item_name, entry.src
                        ),
                    );
                    entry.dest = entry.src.clone();
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    struct PlannedFile {
        src: String,
        dest: String,
        slot: FileSlot,
        items: Vec<String>,
        item_set: HashSet<String>,
    }

    // Coalesce identical `(src, effective_default_dest)` entries across items so
    // shared files never produce duplicate destinations.
    let mut coalesced: Vec<PlannedFile> = Vec::new();
    let mut coalesced_idx: HashMap<(String, String), usize> = HashMap::new();
    for entry in per_item_files {
        let key = (
            entry.src.clone(),
            effective_default_dest(entry.slot, &entry.dest),
        );
        let idx = *coalesced_idx.entry(key).or_insert_with(|| {
            let next = coalesced.len();
            coalesced.push(PlannedFile {
                src: entry.src,
                dest: entry.dest,
                slot: entry.slot,
                items: Vec::new(),
                item_set: HashSet::new(),
            });
            next
        });
        let planned = &mut coalesced[idx];
        if planned.item_set.insert(entry.item_name.to_string()) {
            planned.items.push(entry.item_name.to_string());
        }
    }

    if coalesced.len() > MAX_GENERATED_RULES {
        return Err(LpmError::SourcePackage(format!(
            "import would generate {} file rules, exceeding the {MAX_GENERATED_RULES}-rule lpm.config.json limit",
            coalesced.len()
        )));
    }

    let mut rules_json: Vec<serde_json::Value> = Vec::with_capacity(coalesced.len());
    for planned in &coalesced {
        let mut rule = serde_json::Map::new();
        rule.insert("src".into(), serde_json::Value::String(planned.src.clone()));
        if planned.dest != planned.src {
            rule.insert(
                "dest".into(),
                serde_json::Value::String(planned.dest.clone()),
            );
        }
        rule.insert(
            "slot".into(),
            serde_json::Value::String(planned.slot.as_str().to_string()),
        );
        rule.insert("include".into(), serde_json::Value::String("when".into()));
        let cond_val = if planned.items.len() == 1 {
            serde_json::Value::String(planned.items[0].clone())
        } else {
            serde_json::Value::Array(
                planned
                    .items
                    .iter()
                    .map(|name| serde_json::Value::String(name.clone()))
                    .collect(),
            )
        };
        let mut cond_map = serde_json::Map::new();
        cond_map.insert("components".into(), cond_val);
        rule.insert("condition".into(), serde_json::Value::Object(cond_map));
        rules_json.push(serde_json::Value::Object(rule));
    }

    let mut deps_by_item = serde_json::Map::new();
    let mut dev_deps_by_item = serde_json::Map::new();
    for item in &imported_items {
        let item_name = item.name.trim();
        let deps = dedupe_non_empty(&item.dependencies);
        if !deps.is_empty() {
            deps_by_item.insert(item_name.to_string(), serde_json::json!(deps));
        }
        let dev_deps = dedupe_non_empty(&item.dev_dependencies);
        if !dev_deps.is_empty() {
            dev_deps_by_item.insert(item_name.to_string(), serde_json::json!(dev_deps));
        }
    }

    let detected_alias = detect_root_import_alias(project_dir);
    if detected_alias.is_none() {
        push_bounded_warning(
            &mut warnings,
            "no root-mapped path alias found in tsconfig.json/jsconfig.json; set `\"importAlias\"` in lpm.config.json if your source files import each other via an alias such as `@/`".into(),
        );
    }

    let mut config_obj = serde_json::Map::new();
    config_obj.insert(
        "$schema".into(),
        serde_json::Value::String(LPM_CONFIG_SCHEMA_URL.into()),
    );
    config_obj.insert("type".into(), serde_json::Value::String("source".into()));
    config_obj.insert("ecosystem".into(), serde_json::Value::String("js".into()));
    if let Some(alias) = detected_alias {
        config_obj.insert("importAlias".into(), serde_json::Value::String(alias));
    }

    let mut components_field = serde_json::Map::new();
    components_field.insert("type".into(), serde_json::Value::String("select".into()));
    components_field.insert(
        "label".into(),
        serde_json::Value::String("Components to include".into()),
    );
    components_field.insert("multiSelect".into(), serde_json::Value::Bool(true));
    components_field.insert("required".into(), serde_json::Value::Bool(true));
    components_field.insert("options".into(), serde_json::Value::Array(options_json));

    let mut schema_map = serde_json::Map::new();
    schema_map.insert(
        "components".into(),
        serde_json::Value::Object(components_field),
    );
    config_obj.insert("configSchema".into(), serde_json::Value::Object(schema_map));

    if imported_items.len() == 1 {
        let mut defaults = serde_json::Map::new();
        defaults.insert(
            "components".into(),
            serde_json::Value::String(imported_items[0].name.trim().to_string()),
        );
        config_obj.insert("defaultConfig".into(), serde_json::Value::Object(defaults));
    }

    config_obj.insert("files".into(), serde_json::Value::Array(rules_json));

    if !deps_by_item.is_empty() {
        let mut dep_root = serde_json::Map::new();
        dep_root.insert("components".into(), serde_json::Value::Object(deps_by_item));
        config_obj.insert("dependencies".into(), serde_json::Value::Object(dep_root));
    }
    if !dev_deps_by_item.is_empty() {
        let mut dev_root = serde_json::Map::new();
        dev_root.insert(
            "components".into(),
            serde_json::Value::Object(dev_deps_by_item),
        );
        config_obj.insert(
            "devDependencies".into(),
            serde_json::Value::Object(dev_root),
        );
    }

    let config_value = serde_json::Value::Object(config_obj);

    // Check compact JSON byte size before running full schema validation so
    // oversized manifests fail immediately without allocating a huge buffer.
    ensure_compact_json_within_limit(&config_value, MAX_CONFIG_BYTES)?;

    lpm_source_config::validate(&config_value).map_err(|error| {
        LpmError::SourcePackage(format!(
            "generated lpm.config.json failed schema validation: {error}"
        ))
    })?;
    let parsed_config = SourceConfig::from_validated(config_value.clone())?;
    let mut check_errors = Vec::new();
    for problem in lpm_source_config::check(
        &parsed_config,
        &shipped_paths,
        validate_dependency_spec,
        |_| TemplateFile::Text(""),
        true,
    ) {
        match problem.severity {
            lpm_source_config::Severity::Error => check_errors.push(problem.message),
            lpm_source_config::Severity::Warning => {
                push_bounded_warning(&mut warnings, problem.message)
            }
        }
    }
    if !check_errors.is_empty() {
        let mut msg = String::from("generated lpm.config.json failed validation:");
        for err in &check_errors {
            msg.push_str("\n  - ");
            msg.push_str(&sanitize_terminal_inline(err));
        }
        return Err(LpmError::SourcePackage(msg));
    }

    let suggested_name = manifest
        .name
        .as_deref()
        .and_then(sanitize_suggested_pkg_name);

    Ok(ConvertedRegistry {
        config_value,
        items_imported: imported_items.len(),
        items_skipped,
        file_rules_generated: coalesced.len(),
        warnings,
        suggested_name,
        shipped_paths,
    })
}

fn ensure_compact_json_within_limit(
    value: &serde_json::Value,
    limit: usize,
) -> Result<(), LpmError> {
    struct CountingWriter {
        written: usize,
        limit: usize,
        exceeded: bool,
    }
    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written = self.written.saturating_add(buf.len());
            if self.written > self.limit {
                self.exceeded = true;
                return Err(std::io::Error::other("size limit exceeded"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = CountingWriter {
        written: 0,
        limit,
        exceeded: false,
    };
    if let Err(err) = serde_json::to_writer(&mut counter, value) {
        if counter.exceeded {
            return Err(LpmError::SourcePackage(format!(
                "generated lpm.config.json exceeds the {} KiB LPM.dev Registry limit",
                limit / 1024
            )));
        }
        return Err(LpmError::Json(err));
    }
    Ok(())
}

fn item_delivers_any_file(
    start: &str,
    items_with_direct_files: &HashSet<&str>,
    graph: &HashMap<&str, Vec<String>>,
) -> bool {
    let mut stack = vec![start];
    let mut visited = HashSet::new();
    while let Some(node) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        if items_with_direct_files.contains(node) {
            return true;
        }
        if let Some(deps) = graph.get(node) {
            for dep in deps {
                stack.push(dep.as_str());
            }
        }
    }
    false
}

fn effective_default_dest(slot: FileSlot, dest: &str) -> String {
    let prefix = match slot {
        FileSlot::Ui => "components/ui/",
        FileSlot::Components => "components/",
        FileSlot::Hooks => "hooks/",
        FileSlot::Lib | FileSlot::Utils => "lib/",
        FileSlot::Styles => "styles/",
        FileSlot::Root => "",
    };
    let joined = if prefix.is_empty() {
        dest.to_string()
    } else {
        format!("{prefix}{dest}")
    };
    joined.to_lowercase()
}

fn validate_dependency_spec(spec: &str) -> Result<String, String> {
    let (name, intent) =
        crate::save_spec::parse_save_intent(spec).map_err(|error| match error {
            crate::save_spec::SaveIntentError::Name(error) => error.to_string(),
            crate::save_spec::SaveIntentError::VersionToken(reason) => {
                format!("'{spec}': {reason}")
            }
        })?;
    if matches!(intent, crate::save_spec::UserSaveIntent::Workspace(_)) {
        return Err(format!(
            "'{spec}' is a workspace: selector, and a source package's dependencies must come from a registry"
        ));
    }
    Ok(name)
}

fn dedupe_non_empty(values: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for raw in values {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn is_valid_option_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name == "." || name == ".." || name.contains("..") {
        return false;
    }
    let bytes = name.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn detect_requires_cycle(
    items: &[&ShadcnRegistryManifestItem],
    graph: &HashMap<&str, Vec<String>>,
) -> Result<(), LpmError> {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Mark {
        Visiting,
        Visited,
    }

    let mut marks: HashMap<&str, Mark> = HashMap::new();
    let mut path_stack: Vec<&str> = Vec::new();

    for item in items {
        let root = item.name.trim();
        if marks.contains_key(root) {
            continue;
        }
        let mut work: Vec<(&str, usize)> = vec![(root, 0)];
        marks.insert(root, Mark::Visiting);
        path_stack.push(root);

        while let Some((node, next_idx)) = work.last_mut() {
            let neighbors = graph.get(*node).map_or(&[][..], Vec::as_slice);
            if *next_idx < neighbors.len() {
                let dep = neighbors[*next_idx].as_str();
                *next_idx += 1;
                match marks.get(dep).copied() {
                    Some(Mark::Visiting) => {
                        let start = path_stack.iter().position(|&n| n == dep).unwrap_or(0);
                        let mut cycle: Vec<&str> = path_stack[start..].to_vec();
                        cycle.push(dep);
                        return Err(LpmError::SourcePackage(format!(
                            "circular registryDependencies detected in shadcn registry.json: {}",
                            cycle.join(" -> ")
                        )));
                    }
                    Some(Mark::Visited) => {}
                    None => {
                        marks.insert(dep, Mark::Visiting);
                        path_stack.push(dep);
                        work.push((dep, 0));
                    }
                }
            } else {
                marks.insert(*node, Mark::Visited);
                work.pop();
                path_stack.pop();
            }
        }
    }
    Ok(())
}

fn is_forbidden_or_excluded_path(normalized: &str) -> bool {
    let mut segments = normalized.split('/');
    let Some(first) = segments.next() else {
        return true;
    };
    let first_lower = first.to_ascii_lowercase();
    if matches!(
        first_lower.as_str(),
        ".lpm"
            | "node_modules"
            | "lpm-skills"
            | "lpm-changes"
            | ".env"
            | ".npmrc"
            | ".gitignore"
            | ".npmignore"
            | "package.json"
            | "lpm.config.json"
            | "lpm.lock"
            | "lpm-sources.json"
            | "lpm-agent-skills.json"
            | "package-lock.json"
    ) || first_lower.starts_with(".env.")
        && !matches!(
            first_lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        )
    {
        return true;
    }
    for segment in std::iter::once(first).chain(segments) {
        if lpm_common::names::is_git_dir_name(segment)
            || segment.eq_ignore_ascii_case("node_modules")
        {
            return true;
        }
    }
    false
}

fn validate_and_normalize_source_file(
    project_dir: &Path,
    project_canonical: &Path,
    item_name: &str,
    raw_path: &str,
    cache: &mut HashMap<String, String>,
) -> Result<String, LpmError> {
    let normalized = normalize_safe_relative_path(raw_path).ok_or_else(|| {
        LpmError::SourcePackage(format!(
            "item '{item_name}' references unsafe or non-portable file path '{}'",
            sanitize_terminal_inline(raw_path)
        ))
    })?;
    if let Some(cached) = cache.get(&normalized) {
        return Ok(cached.clone());
    }
    if is_forbidden_or_excluded_path(&normalized) {
        return Err(LpmError::SourcePackage(format!(
            "item '{item_name}' references reserved or publish-excluded path '{}'",
            sanitize_terminal_inline(&normalized)
        )));
    }

    // Walk every intermediate component under `project_dir` so in-project
    // directory symlinks are rejected up front (matching `lpm publish` and `lpm add`).
    let mut cur = project_dir.to_path_buf();
    let segments: Vec<&str> = normalized.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = std::fs::symlink_metadata(&cur).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                LpmError::SourcePackage(format!(
                    "file '{}' referenced by item '{item_name}' does not exist in '{}'",
                    sanitize_terminal_inline(&normalized),
                    sanitize_terminal_inline(&project_dir.display().to_string())
                ))
            } else {
                LpmError::Io(error)
            }
        })?;
        if lpm_common::is_symlink_or_junction(&meta) {
            return Err(LpmError::SourcePackage(format!(
                "file '{}' referenced by item '{item_name}' traverses a symbolic link or junction",
                sanitize_terminal_inline(&normalized)
            )));
        }
        let is_last = idx + 1 == segments.len();
        if is_last && !meta.is_file() {
            return Err(LpmError::SourcePackage(format!(
                "file '{}' referenced by item '{item_name}' must be a regular file",
                sanitize_terminal_inline(&normalized)
            )));
        }
        if !is_last && !meta.is_dir() {
            return Err(LpmError::SourcePackage(format!(
                "file '{}' referenced by item '{item_name}' has a non-directory parent",
                sanitize_terminal_inline(&normalized)
            )));
        }
    }

    let canonical = std::fs::canonicalize(&cur).map_err(LpmError::Io)?;
    let Ok(rel_canonical) = canonical.strip_prefix(project_canonical) else {
        return Err(LpmError::SourcePackage(format!(
            "file '{}' referenced by item '{item_name}' escapes the project directory",
            sanitize_terminal_inline(&normalized)
        )));
    };
    let rel_lossy = rel_canonical.to_string_lossy();
    let on_disk_rel = lpm_source_config::with_forward_slashes(&rel_lossy);
    if on_disk_rel != normalized {
        return Err(LpmError::SourcePackage(format!(
            "file '{}' referenced by item '{item_name}' does not match on-disk casing '{}' (lpm publish requires exact casing)",
            sanitize_terminal_inline(&normalized),
            sanitize_terminal_inline(&on_disk_rel)
        )));
    }
    cache.insert(normalized.clone(), normalized.clone());
    Ok(normalized)
}

fn map_shadcn_file_to_slot_and_dest(
    item_name: &str,
    file: &ShadcnRegistryManifestFile,
    normalized_src: &str,
) -> Result<(FileSlot, String, bool), LpmError> {
    if let Some(raw_target) = file
        .target
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let normalized_target_slashes = raw_target.replace('\\', "/");
        let (slot, remainder) = if let Some(rest) = normalized_target_slashes.strip_prefix("~/") {
            (FileSlot::Root, rest)
        } else if let Some(rest) = normalized_target_slashes.strip_prefix("@ui/") {
            (FileSlot::Ui, rest)
        } else if let Some(rest) = normalized_target_slashes.strip_prefix("@components/") {
            (FileSlot::Components, rest)
        } else if let Some(rest) = normalized_target_slashes.strip_prefix("@hooks/") {
            (FileSlot::Hooks, rest)
        } else if let Some(rest) = normalized_target_slashes.strip_prefix("@lib/") {
            (FileSlot::Lib, rest)
        } else if let Some(rest) = normalized_target_slashes.strip_prefix("@utils/") {
            (FileSlot::Utils, rest)
        } else {
            (FileSlot::Root, normalized_target_slashes.as_str())
        };
        let dest = normalize_safe_relative_path(remainder).ok_or_else(|| {
            LpmError::SourcePackage(format!(
                "item '{item_name}' has unsafe or non-portable target path '{}'",
                sanitize_terminal_inline(raw_target)
            ))
        })?;
        if slot == FileSlot::Root && is_forbidden_or_excluded_path(&dest) {
            return Err(LpmError::SourcePackage(format!(
                "item '{item_name}' targets reserved or sensitive root path '{}'",
                sanitize_terminal_inline(&dest)
            )));
        }
        return Ok((slot, dest, true));
    }

    if file.file_type == RegistryItemType::File {
        return Err(LpmError::SourcePackage(format!(
            "file '{}' in item '{item_name}' has type 'registry:file' without a required `target` path",
            sanitize_terminal_inline(normalized_src)
        )));
    }

    let slot = match file.file_type {
        RegistryItemType::Ui => FileSlot::Ui,
        RegistryItemType::Hook => FileSlot::Hooks,
        RegistryItemType::Lib => FileSlot::Lib,
        RegistryItemType::Page => FileSlot::Root,
        _ => FileSlot::Components,
    };

    let dest = derive_slot_dest(slot, normalized_src);
    Ok((slot, dest, false))
}

fn matches_slot_dir_name(segment: &str, slot: FileSlot) -> bool {
    match slot {
        FileSlot::Ui => segment == "ui",
        FileSlot::Components => matches!(segment, "components" | "blocks" | "examples"),
        FileSlot::Hooks => segment == "hooks",
        FileSlot::Lib | FileSlot::Utils => matches!(segment, "lib" | "utils"),
        FileSlot::Styles => segment == "styles",
        FileSlot::Root => false,
    }
}

fn derive_slot_dest(slot: FileSlot, normalized_src: &str) -> String {
    if slot == FileSlot::Root {
        return normalized_src.to_string();
    }

    let segments: Vec<&str> = normalized_src.split('/').collect();
    let mut slice: &[&str] = &segments[..];
    if slice.len() >= 2 && slice[0] == "src" {
        slice = &slice[1..];
    }
    if slice.len() >= 4 && slice[0] == "registry" {
        if matches!(
            slice[2],
            "ui" | "components" | "hooks" | "lib" | "blocks" | "examples"
        ) {
            slice = &slice[3..];
        } else {
            slice = &slice[2..];
        }
    } else if slice.len() >= 3 && slice[0] == "registry" {
        slice = &slice[2..];
    }

    if slot == FileSlot::Ui && slice.len() >= 3 && slice[0] == "components" && slice[1] == "ui" {
        slice = &slice[2..];
    } else if slice.len() >= 2 && matches_slot_dir_name(slice[0], slot) {
        slice = &slice[1..];
    }

    if slice.is_empty() {
        segments
            .last()
            .copied()
            .unwrap_or(normalized_src)
            .to_string()
    } else {
        slice.join("/")
    }
}

fn normalize_safe_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    if lpm_source_config::starts_with_drive(trimmed) {
        return None;
    }
    let mut parts = Vec::new();
    for segment in trimmed.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".."
            || !lpm_common::names::is_portable_file_name(segment)
            || lpm_common::names::is_git_dir_name(segment)
        {
            return None;
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn sanitize_suggested_pkg_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let base = if trimmed.starts_with('@') {
        trimmed.split_once('/').map_or(trimmed, |(_, rest)| rest)
    } else {
        trimmed
    };
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= MAX_SUGGESTED_NAME_LEN {
            break;
        }
    }
    let cleaned = out.trim_matches('-').to_string();
    if cleaned.is_empty() || cleaned.len() > MAX_SUGGESTED_NAME_LEN {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_file(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn convert_manifest_generates_valid_v2_config_with_requires_slots_and_coalesced_shared_files() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "tsconfig.json",
            r#"{"compilerOptions":{"paths":{"@/*":["./*"]}}}"#,
        );
        write_file(
            dir.path(),
            "registry/new-york/lib/utils.ts",
            "export const cn = () => '';\n",
        );
        write_file(
            dir.path(),
            "registry/new-york/ui/button.tsx",
            "export const Button = () => null;\n",
        );
        write_file(
            dir.path(),
            "registry/new-york/ui/card.tsx",
            "export const Card = () => null;\n",
        );
        write_file(
            dir.path(),
            "registry/new-york/hooks/use-mobile.ts",
            "export const useMobile = () => false;\n",
        );

        let manifest: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "name": "Acme UI",
                "items": [
                    {
                        "name": "brand-theme",
                        "type": "registry:theme",
                        "files": []
                    },
                    {
                        "name": "utils",
                        "title": "Utility Helpers",
                        "type": "registry:lib",
                        "dependencies": ["clsx", "tailwind-merge"],
                        "files": [
                            { "path": "registry/new-york/lib/utils.ts", "type": "registry:lib" }
                        ]
                    },
                    {
                        "name": "button",
                        "title": "Button",
                        "type": "registry:ui",
                        "dependencies": ["@radix-ui/react-slot@^1.1.0"],
                        "devDependencies": ["vitest"],
                        "registryDependencies": [
                            "utils",
                            "brand-theme",
                            "https://ui.shadcn.com/r/styles/new-york/badge.json?token=SECRET_123"
                        ],
                        "files": [
                            { "path": "registry/new-york/ui/button.tsx", "type": "registry:ui" },
                            { "path": "registry/new-york/lib/utils.ts", "type": "registry:lib" }
                        ]
                    },
                    {
                        "name": "card",
                        "type": "registry:ui",
                        "registryDependencies": ["button"],
                        "files": [
                            { "path": "registry/new-york/ui/card.tsx", "type": "registry:ui" },
                            { "path": "registry/new-york/hooks/use-mobile.ts", "type": "registry:hook" }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();

        let converted = convert_manifest(dir.path(), &manifest).unwrap();
        assert_eq!(converted.items_imported, 3);
        assert_eq!(converted.items_skipped, 1);
        assert_eq!(converted.file_rules_generated, 4);
        assert_eq!(converted.suggested_name.as_deref(), Some("acme-ui"));
        assert_eq!(converted.config_value["importAlias"], "@/");
        assert!(
            converted
                .warnings
                .iter()
                .any(|w| w.contains("brand-theme") && w.contains("skipped init-only item")),
            "warnings: {:?}",
            converted.warnings
        );
        assert!(
            converted.warnings.iter().all(|w| !w.contains("SECRET_123")),
            "query credentials must be redacted from warnings: {:?}",
            converted.warnings
        );

        let files = converted.config_value["files"].as_array().unwrap();
        let utils_rule = files
            .iter()
            .find(|r| r["src"] == "registry/new-york/lib/utils.ts")
            .unwrap();
        assert_eq!(utils_rule["slot"], "lib");
        assert_eq!(utils_rule["dest"], "utils.ts");
        assert_eq!(
            utils_rule["condition"]["components"],
            serde_json::json!(["utils", "button"])
        );

        let button_opt = converted.config_value["configSchema"]["components"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["value"] == "button")
            .unwrap();
        assert_eq!(button_opt["requires"], serde_json::json!(["utils"]));
    }

    #[test]
    fn convert_manifest_rejects_circular_and_self_registry_dependencies() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "a.tsx", "export const A = 1;\n");
        write_file(dir.path(), "b.tsx", "export const B = 2;\n");

        let cycle: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "a",
                        "type": "registry:ui",
                        "registryDependencies": ["b"],
                        "files": [{ "path": "a.tsx", "type": "registry:ui" }]
                    },
                    {
                        "name": "b",
                        "type": "registry:ui",
                        "registryDependencies": ["a"],
                        "files": [{ "path": "b.tsx", "type": "registry:ui" }]
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(
            convert_manifest(dir.path(), &cycle)
                .err()
                .expect("cycle must fail")
                .to_string()
                .contains("circular registryDependencies")
        );

        let self_dep: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "a",
                        "type": "registry:ui",
                        "registryDependencies": ["a"],
                        "files": [{ "path": "a.tsx", "type": "registry:ui" }]
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(
            convert_manifest(dir.path(), &self_dep)
                .err()
                .expect("self dep must fail")
                .to_string()
                .contains("a -> a")
        );
    }

    #[test]
    fn convert_manifest_rejects_missing_traversal_unportable_and_reserved_paths() {
        let dir = TempDir::new().unwrap();
        write_file(dir.path(), "src/ok.tsx", "export const Ok = 1;\n");

        for bad_path in ["../outside.tsx", "src/missing.tsx", ".git/config", ".env"] {
            let manifest: ShadcnRegistryManifest = serde_json::from_str(&format!(
                r#"{{"items":[{{"name":"bad","type":"registry:ui","files":[{{"path":"{bad_path}","type":"registry:ui"}}]}}]}}"#
            ))
            .unwrap();
            assert!(
                convert_manifest(dir.path(), &manifest).is_err(),
                "path '{bad_path}' must be rejected"
            );
        }

        let bad_target: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "bad-target",
                        "type": "registry:block",
                        "files": [
                            { "path": "src/ok.tsx", "type": "registry:file", "target": "~/app/foo?.tsx" }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(convert_manifest(dir.path(), &bad_target).is_err());
    }

    #[test]
    fn convert_manifest_maps_named_slot_targets_and_rejects_conflicting_explicit_targets() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "registry/pages/a.tsx",
            "export default function A() {}\n",
        );
        write_file(
            dir.path(),
            "registry/pages/b.tsx",
            "export default function B() {}\n",
        );

        let named_target: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "dashboard",
                        "type": "registry:block",
                        "files": [
                            {
                                "path": "registry/pages/a.tsx",
                                "type": "registry:page",
                                "target": "~/app/dashboard/page.tsx"
                            },
                            {
                                "path": "registry/pages/b.tsx",
                                "type": "registry:ui",
                                "target": "@ui/custom-btn.tsx"
                            }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();

        let converted = convert_manifest(dir.path(), &named_target).unwrap();
        assert_eq!(converted.config_value["files"][0]["slot"], "root");
        assert_eq!(
            converted.config_value["files"][0]["dest"],
            "app/dashboard/page.tsx"
        );
        assert_eq!(converted.config_value["files"][1]["slot"], "ui");
        assert_eq!(converted.config_value["files"][1]["dest"], "custom-btn.tsx");

        let colliding_targets: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "login-a",
                        "type": "registry:block",
                        "files": [
                            { "path": "registry/pages/a.tsx", "type": "registry:page", "target": "~/app/login/page.tsx" }
                        ]
                    },
                    {
                        "name": "login-b",
                        "type": "registry:block",
                        "files": [
                            { "path": "registry/pages/b.tsx", "type": "registry:page", "target": "~/app/login/page.tsx" }
                        ]
                    }
                ]
            }"#,
        )
        .unwrap();
        let err = convert_manifest(dir.path(), &colliding_targets)
            .err()
            .expect("conflicting explicit targets must fail");
        assert!(
            err.to_string().contains("conflicting explicit target"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_manifest_rejects_items_delivering_no_files() {
        let dir = TempDir::new().unwrap();
        let manifest: ShadcnRegistryManifest = serde_json::from_str(
            r#"{
                "items": [
                    {
                        "name": "empty-kit",
                        "type": "registry:ui",
                        "dependencies": ["clsx"],
                        "files": []
                    }
                ]
            }"#,
        )
        .unwrap();
        let err = convert_manifest(dir.path(), &manifest)
            .err()
            .expect("empty item must fail");
        assert!(
            err.to_string().contains("delivers no files"),
            "unexpected error: {err}"
        );
    }
}
