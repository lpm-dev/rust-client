use super::prelude::*;

/// The most the values `env set` stores at once may hold in all, the most
/// `env import` reads from one file.
const MAX_VALUES_AT_ONCE: usize = lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize;

pub(super) fn env_set(
    env_input: Option<&str>,
    values: &super::arguments::Values,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (resolved_env, config) = resolve_env_from_flag(env_input, project_dir)?;
    let manifest_snapshot =
        super::write_validation::ManifestWriteSnapshot::from_config(config.as_ref());
    let env_label = resolved_env.as_deref().unwrap_or("default");
    let request = super::value_input::Request {
        entries: &values.entries,
        stdin: values.stdin,
        from_files: &values.from_files,
        json_output,
        command: "lpm env set",
        asking: super::value_input::Asking {
            what: "Value",
            environment: env_label,
        },
        total_limit: MAX_VALUES_AT_ONCE,
    };
    // A value that's typed, piped or read waits on the person, so what
    // refuses the write whatever it holds is found first, and the write
    // goes to the project that was checked.
    let arguments = super::value_input::check(&request, &super::value_input::ProcessSources)?;
    super::links::ensure_folder_linked(project_dir, json_output)?;
    let checked = arguments
        .reads_input
        .then(|| {
            lpm_vault::check_values_writable_for_keys(project_dir, env_label, &arguments.keys())
        })
        .transpose()
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    let assignments =
        super::value_input::collect(&request, arguments, &mut super::value_input::ProcessSources)?;
    let pairs: Vec<(&str, &str)> = assignments
        .iter()
        .map(|assignment| (assignment.key.as_str(), assignment.value.as_str()))
        .collect();

    let verify_snapshot = || manifest_snapshot.verify(project_dir, config.as_ref());
    let check = lpm_vault::SchemaWriteCheck {
        schema: config.as_ref().and_then(|c| c.env_schema.as_ref()),
        verify_snapshot: Some(&verify_snapshot),
        expected_payload_digest: None,
    };
    let source = lpm_vault::history::Source::new(lpm_vault::history::Action::Set);
    let outcome = match &checked {
        Some(checked) => lpm_vault::set_checked_with_schema(
            project_dir,
            checked,
            env_label,
            &pairs,
            &check,
            &source,
        ),
        None => lpm_vault::set_env_with_schema(project_dir, env_label, &pairs, &check, &source),
    }
    .map_err(|error| super::write_validation::map_validated_write_error(error, env_label, false))?;

    let stored = stored_values(&pairs);
    if json_output {
        let keys: Vec<&str> = pairs.iter().map(|(k, _)| *k).collect();
        let ignored: Vec<&str> = keys
            .iter()
            .copied()
            .filter(|key| lpm_env::is_denied_env_var(key))
            .collect();
        let value_warnings: Vec<serde_json::Value> = stored
            .iter()
            .filter_map(|(key, value)| {
                lpm_env::check_value_characters(value)
                    .map(|found| super::characters::json(key, &found))
            })
            .collect();
        let mut envelope = super::history::with_history_field(serde_json::json!({
            "success": true,
            "stored": keys,
            "ignored": ignored,
            "env": env_label,
            "value_warnings": value_warnings,
        }));
        if !outcome.fallback_dropped_keys.is_empty() {
            envelope["fallback_dropped_keys"] = serde_json::json!(outcome.fallback_dropped_keys);
        }
        println!("{envelope}");
    } else {
        super::history::report_write();
        for (key, value) in &stored {
            output::success_line(install_ui::terminal_line!(
                "stored {} ({})",
                install_ui::bold(key),
                env_label,
            ));
            if lpm_env::is_denied_env_var(key) {
                output::warn_line(install_ui::terminal_line!(
                    "LPM never passes a project's value for {} to processes",
                    install_ui::bold(key),
                ));
            }
            if let Some(found) = lpm_env::check_value_characters(value) {
                super::characters::warn_stored(key, &found);
            }
        }
        super::write_validation::warn_fallback_dropped(env_label, &outcome.fallback_dropped_keys);
    }
    Ok(())
}

/// Each key once, with the value it was stored with: its last assignment.
fn stored_values<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut seen = std::collections::HashSet::with_capacity(pairs.len());
    let mut stored: Vec<(&str, &str)> = pairs
        .iter()
        .rev()
        .filter(|(key, _)| seen.insert(*key))
        .copied()
        .collect();
    stored.reverse();
    stored
}

pub(super) fn env_get(
    env_input: Option<&str>,
    key: &str,
    reveal: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (resolved_env, config) = resolve_env_from_flag(env_input, project_dir)?;
    let env_label = resolved_env.as_deref().unwrap_or("default");

    let stored =
        lpm_vault::try_get_all_environments_with_protection_for_env(project_dir, env_label)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;

    if stored.protection.is_protected() {
        let schema = config.as_ref().and_then(|c| c.env_schema.as_ref());
        let classifier = super::protection::ProjectEnvClassifier::from_stored(&stored, schema);
        if let Some(value) = stored.values.get(env_label).and_then(|map| map.get(key)) {
            let (shown, is_hidden) = classifier.display_entry(env_label, key, value);
            if is_hidden && reveal {
                return Err(LpmError::env_hidden_reveal_unavailable(Some(
                    key.to_owned(),
                )));
            }
            if json_output {
                println!("{}", env_get_protected_json(key, &shown, is_hidden, None));
            } else if reveal {
                println!("{shown}");
            } else if is_hidden {
                println!(
                    "{}",
                    install_ui::terminal_line!(
                        "{} = {}",
                        install_ui::bold(key),
                        install_ui::dim(&shown),
                    )
                );
            } else {
                println!(
                    "{}",
                    install_ui::terminal_line!("{} = {}", install_ui::bold(key), &shown)
                );
            }
            return Ok(());
        }
        match classifier.brokered_entry(env_label, key) {
            Ok(Some(entry)) => {
                if reveal {
                    return Err(LpmError::env_hidden_reveal_unavailable(Some(
                        key.to_owned(),
                    )));
                }
                let context = lpm_common::secret_mask::format_brokered_context(&entry.label);
                if json_output {
                    println!(
                        "{}",
                        env_get_protected_json(key, &entry.hidden_form, true, Some(&context))
                    );
                } else {
                    println!(
                        "{}",
                        install_ui::terminal_line!(
                            "{} = {} {}",
                            install_ui::bold(key),
                            install_ui::dim(&entry.hidden_form),
                            install_ui::dim(&context),
                        )
                    );
                }
                return Ok(());
            }
            Ok(None) => {
                return Err(LpmError::Env(format!("secret '{key}' not found")));
            }
            Err(_) => {
                return Err(super::protection::unreadable_brokered_mirror_error());
            }
        }
    }

    let value = stored.values.get(env_label).and_then(|map| map.get(key));

    match value {
        Some(value) => {
            if json_output {
                let shown = if reveal {
                    value.as_str()
                } else {
                    "••••••••"
                };
                println!("{}", env_get_json(key, shown));
            } else if reveal {
                println!("{value}");
            } else {
                println!(
                    "{}",
                    install_ui::terminal_line!(
                        "{} = {}",
                        install_ui::bold(key),
                        install_ui::dim("••••••••"),
                    )
                );
            }
        }
        None => {
            return Err(LpmError::Env(format!("secret '{key}' not found")));
        }
    }
    Ok(())
}

/// `key` and `value`, and for scripts written before those fields the value
/// under the key's own name, unless that name is one of the fields.
fn env_get_json(key: &str, shown: &str) -> serde_json::Value {
    let mut object = serde_json::Map::with_capacity(4);
    object.insert("success".to_owned(), true.into());
    object.insert("key".to_owned(), key.into());
    object.insert("value".to_owned(), shown.into());
    if !matches!(key, "success" | "key" | "value") {
        object.insert(key.to_owned(), shown.into());
    }
    serde_json::Value::Object(object)
}

fn env_get_protected_json(
    key: &str,
    shown: &str,
    hidden: bool,
    brokered_context: Option<&str>,
) -> serde_json::Value {
    let mut object = serde_json::Map::with_capacity(6);
    object.insert("success".to_owned(), true.into());
    object.insert("key".to_owned(), key.into());
    object.insert("value".to_owned(), shown.into());
    object.insert("hidden".to_owned(), hidden.into());
    if let Some(context) = brokered_context {
        object.insert("brokered".to_owned(), true.into());
        object.insert("context".to_owned(), context.into());
    }
    serde_json::Value::Object(object)
}

pub(super) fn env_list(
    env_input: Option<&str>,
    reveal: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (resolved_env, config) = resolve_env_from_flag(env_input, project_dir)?;
    vars_list(
        project_dir,
        resolved_env.as_deref(),
        config.as_ref(),
        reveal,
        json_output,
    )?;
    Ok(())
}

pub(super) fn env_delete(
    env_input: Option<&str>,
    keys: &[String],
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let resolved_env = resolve_env_name_only(env_input, project_dir)?;
    let env_label = resolved_env.as_deref().unwrap_or("default");

    let source = lpm_vault::history::Source::new(lpm_vault::history::Action::Delete);
    let deleted = match &resolved_env {
        Some(env) => lpm_vault::delete_env(project_dir, env, &keys, &source),
        None => lpm_vault::delete(project_dir, &keys, &source),
    }
    .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
    let not_found: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|key| !deleted.iter().any(|deleted| deleted == key))
        .collect();

    if json_output {
        println!(
            "{}",
            super::history::with_history_field(serde_json::json!({
                "success": true,
                "deleted": deleted,
                "notFound": not_found,
                "env": env_label,
            }))
        );
    } else {
        if !deleted.is_empty() {
            super::history::report_write();
        }
        for key in &deleted {
            output::success_line(install_ui::terminal_line!(
                "deleted {} ({})",
                install_ui::bold(key),
                env_label,
            ));
        }
        for key in &not_found {
            install_ui::warn_line(install_ui::terminal_line!(
                "{} was not set ({}); nothing to delete",
                install_ui::bold(key),
                env_label,
            ));
        }
    }
    Ok(())
}

/// The `lpm env import` argument that reads the file from standard input.
const STANDARD_INPUT: &str = "-";

pub(super) fn env_import(
    env_input: Option<&str>,
    file: &str,
    overwrite: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (resolved_env, config) = resolve_env_from_flag(env_input, project_dir)?;
    let manifest_snapshot =
        super::write_validation::ManifestWriteSnapshot::from_config(config.as_ref());
    let env_label = resolved_env.as_deref().unwrap_or("default");

    let verify_snapshot = || manifest_snapshot.verify(project_dir, config.as_ref());
    let check = lpm_vault::SchemaWriteCheck {
        schema: config.as_ref().and_then(|c| c.env_schema.as_ref()),
        verify_snapshot: Some(&verify_snapshot),
        expected_payload_digest: None,
    };

    // Reading a pipe waits on its writer, so what refuses the write whatever
    // it holds is found first, and the import goes to the project that was
    // checked. A regular file is read at once, so the import's write checks.
    let checked_values = || {
        lpm_vault::check_values_writable(project_dir)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))
    };
    let (imported, warnings) = if file == STANDARD_INPUT {
        refuse_terminal_stdin_for_import()?;
        let checked = checked_values()?;
        let content = read_piped_env_file()?;
        let source = lpm_vault::history::Source::new(lpm_vault::history::Action::Import);
        let imported = lpm_vault::import_env_content_checked_with_schema(
            project_dir,
            &checked,
            resolved_env.as_deref(),
            &content,
            overwrite,
            &check,
            &source,
        )
        .map_err(|error| {
            super::write_validation::map_validated_write_error(error, env_label, false)
        })?;
        (imported, Vec::new())
    } else {
        let path = invocation_relative(file)?;
        let opened = lpm_vault::open_env_file_to_import(&path)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
        let checked = opened.can_wait().then(checked_values).transpose()?;
        let source = lpm_vault::history::Source::with_detail(
            lpm_vault::history::Action::Import,
            lpm_vault::history::SourceDetail {
                file_name: path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| !name.is_empty() && name.len() <= 255)
                    .map(str::to_owned),
                ..lpm_vault::history::SourceDetail::default()
            },
        );
        let imported = match &checked {
            Some(checked) => lpm_vault::import_env_file_checked_with_schema(
                project_dir,
                checked,
                resolved_env.as_deref(),
                opened,
                overwrite,
                &check,
                &source,
            ),
            None => lpm_vault::import_env_file_with_schema(
                project_dir,
                resolved_env.as_deref(),
                opened,
                overwrite,
                &check,
                &source,
            ),
        }
        .map_err(|error| {
            super::write_validation::map_validated_write_error(error, env_label, false)
        })?;
        let warnings = keep_env_source_ignored(project_dir, &path)?;
        (imported, warnings)
    };
    let count = imported.count;
    let mut warnings = warnings;
    for skipped in &imported.skipped_lines {
        warnings.push(format!(
            "line {}: skipped unreadable line ({})",
            skipped.line, skipped.reason
        ));
    }

    if json_output {
        let mut envelope = super::history::with_history_field(serde_json::json!({
            "success": true,
            "imported": count,
            "from": file,
            "env": env_label,
            "warnings": warnings,
            "value_warnings": super::characters::json_list(&imported.characters),
        }));
        if !imported.skipped_lines.is_empty() {
            envelope["skipped_lines"] = serde_json::json!(imported.skipped_lines);
        }
        if !imported.fallback_dropped_keys.is_empty() {
            envelope["fallback_dropped_keys"] = serde_json::json!(imported.fallback_dropped_keys);
        }
        println!("{envelope}");
    } else {
        super::history::report_write();
        print_secret_file_warnings(&warnings);
        output::success_line(install_ui::terminal_line!(
            "imported {} secret{} from {} ({})",
            install_ui::bold(&count.to_string()),
            if count == 1 { "" } else { "s" },
            install_ui::cyan(if file == STANDARD_INPUT {
                "standard input"
            } else {
                file
            }),
            env_label,
        ));
        for (key, found) in &imported.characters {
            super::characters::warn_stored(key, found);
        }
        super::write_validation::warn_fallback_dropped(env_label, &imported.fallback_dropped_keys);
    }
    Ok(())
}

pub(super) fn env_export(
    env_input: Option<&str>,
    file: &str,
    ci: bool,
    allow_missing_env: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    if ci {
        return super::ci::emit_project_env_for_ci(
            project_dir,
            env_input,
            super::ci::CiEnvDestination::DotenvFile(file),
            allow_missing_env,
            json_output,
        );
    }
    let path = invocation_relative(file)?;

    let (resolved_env, config) = resolve_env_from_flag(env_input, project_dir)?;
    let env_label = resolved_env.as_deref().unwrap_or("default");

    let stored =
        lpm_vault::try_get_all_environments_with_protection_for_env(project_dir, env_label)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;

    if stored.protection.is_protected() {
        let schema = config.as_ref().and_then(|c| c.env_schema.as_ref());
        let classifier = super::protection::ProjectEnvClassifier::from_stored(&stored, schema);
        let empty_map = HashMap::new();
        let env_vars = stored.values.get(env_label).unwrap_or(&empty_map);
        let secret_keys: std::collections::HashSet<String> = schema
            .map(|s| {
                s.vars
                    .iter()
                    .filter(|(_, rule)| rule.secret)
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        let out = super::protection::format_protected_env_output(
            env_vars,
            &stored.protection,
            &stored.brokered,
            env_label,
            |key, value| classifier.is_hidden(env_label, key, value),
            schema,
            lpm_env::EvalContext {
                environment: env_label,
                stage: lpm_env::EnvStage::Runtime,
                service: None,
            },
            None,
            lpm_env::PrintFormat::Dotenv,
            &secret_keys,
        )?;
        super::protection::note_omitted_hidden_keys(&out.omitted_keys);
        let written = out.emitted_count > 0 || !out.omitted_keys.is_empty();
        let warnings = if written {
            let mut content = out.rendered;
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            let write = lpm_common::project_secret::write_secret_file(
                project_dir,
                &path,
                content.as_bytes(),
                lpm_common::project_secret::SecretFileOptions {
                    ignore_file: lpm_common::project_secret::IgnoreFile::ProjectGitignore,
                    on_ignore_failure: lpm_common::project_secret::IgnoreFailure::Refuse,
                    existing: lpm_common::project_secret::Existing::Replace,
                },
            )
            .map_err(LpmError::from)?;
            write.warnings
        } else {
            Vec::new()
        };
        if json_output {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "exported": out.emitted_count,
                    "written": written,
                    "omitted_hidden": out.omitted_keys.len(),
                    "to": file,
                    "env": env_label,
                    "warnings": warnings,
                })
            );
        } else if !written {
            output::info_line(install_ui::terminal_line!(
                "no secrets stored in {}; {} was not written",
                env_label,
                install_ui::cyan(file),
            ));
        } else if out.emitted_count == 0 {
            print_secret_file_warnings(&warnings);
            output::success_line(install_ui::terminal_line!(
                "wrote {} with {} hidden secret{} omitted ({})",
                install_ui::cyan(file),
                install_ui::bold(&out.omitted_keys.len().to_string()),
                if out.omitted_keys.len() == 1 { "" } else { "s" },
                env_label,
            ));
        } else {
            print_secret_file_warnings(&warnings);
            output::success_line(install_ui::terminal_line!(
                "exported {} secret{} to {} ({})",
                install_ui::bold(&out.emitted_count.to_string()),
                if out.emitted_count == 1 { "" } else { "s" },
                install_ui::cyan(file),
                env_label,
            ));
        }
        return Ok(());
    }

    let content = stored
        .values
        .get(env_label)
        .filter(|secrets| !secrets.is_empty())
        .map(|secrets| {
            lpm_vault::try_format_env_file_content(secrets)
                .map(|rendered| (rendered, secrets.len()))
        })
        .transpose()
        .map_err(LpmError::Env)?;
    let (count, warnings) = match content {
        None => (0, Vec::new()),
        Some((content, count)) => {
            let write = lpm_common::project_secret::write_secret_file(
                project_dir,
                &path,
                content.as_bytes(),
                lpm_common::project_secret::SecretFileOptions {
                    ignore_file: lpm_common::project_secret::IgnoreFile::ProjectGitignore,
                    on_ignore_failure: lpm_common::project_secret::IgnoreFailure::Refuse,
                    existing: lpm_common::project_secret::Existing::Replace,
                },
            )
            .map_err(LpmError::from)?;
            (count, write.warnings)
        }
    };

    let written = count > 0;
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "exported": count,
                "written": written,
                "to": file,
                "env": env_label,
                "warnings": warnings,
            })
        );
    } else if !written {
        output::info_line(install_ui::terminal_line!(
            "no secrets stored in {}; {} was not written",
            env_label,
            install_ui::cyan(file),
        ));
    } else {
        print_secret_file_warnings(&warnings);
        output::success_line(install_ui::terminal_line!(
            "exported {} secret{} to {} ({})",
            install_ui::bold(&count.to_string()),
            if count == 1 { "" } else { "s" },
            install_ui::cyan(file),
            env_label,
        ));
    }
    Ok(())
}

/// A .env file piped to `lpm env import -`, as large as a .env file may be.
/// A terminal is refused: what's pasted there shows on screen, and the
/// import would wait for an end of input the person may not know to type.
fn refuse_terminal_stdin_for_import() -> Result<(), LpmError> {
    use std::io::IsTerminal as _;

    if std::io::stdin().is_terminal() {
        return Err(LpmError::Env(
            "`lpm env import -` reads a .env file piped to lpm, but standard input is this terminal. Pipe the file in, such as `op inject -i .env.tpl | lpm env import -`, or name the file: `lpm env import .env`".into(),
        ));
    }
    Ok(())
}

fn read_piped_env_file() -> Result<zeroize::Zeroizing<String>, LpmError> {
    use lpm_common::secret_read::SecretReadError;

    let limit = usize::try_from(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).unwrap_or(usize::MAX);
    lpm_common::secret_read::read_secret_stdin(limit).map_err(|error| {
        LpmError::Env(match error {
            SecretReadError::TooLarge => format!(
                "the .env file piped to `lpm env import -` is larger than {} MiB",
                lpm_common::CONFIG_FILE_SIZE_CAP_BYTES / (1024 * 1024)
            ),
            SecretReadError::NotText => {
                "the .env file piped to `lpm env import -` isn't UTF-8 text".into()
            }
            SecretReadError::NotFileOrPipe => format!(
                "`lpm env import -` reads a .env file piped to lpm or redirected from a file, but standard input is a device, such as a terminal or {}",
                super::value_input::NULL_DEVICE
            ),
            SecretReadError::Directory => {
                "`lpm env import -` reads a .env file piped to lpm or redirected from a file, but standard input is a directory".into()
            }
            other => format!("failed to read standard input: {other}"),
        })
    })
}

/// `file` as the user typed it, relative to the directory the command ran
/// in, which can be below the project.
pub(super) fn invocation_relative(file: &str) -> Result<std::path::PathBuf, LpmError> {
    std::path::absolute(file)
        .map_err(|error| LpmError::Env(format!("failed to resolve {file}: {error}")))
}

/// Keeps an env file the user imported from, which holds secrets, out of
/// git. Failing to is a warning: the import already happened.
pub(super) fn keep_env_source_ignored(
    project_dir: &std::path::Path,
    source: &std::path::Path,
) -> Result<Vec<String>, LpmError> {
    lpm_common::project_secret::keep_secret_file_ignored(
        project_dir,
        source,
        lpm_common::project_secret::IgnoreFile::ProjectGitignore,
        lpm_common::project_secret::IgnoreFailure::Warn,
    )
    .map(|(_, warnings)| warnings)
    .map_err(LpmError::from)
}

pub(super) fn print_secret_file_warnings(warnings: &[String]) {
    for warning in warnings {
        output::warn(warning);
    }
}

pub(super) fn resolve_env_name_only(
    env_input: Option<&str>,
    project_dir: &std::path::Path,
) -> Result<Option<String>, LpmError> {
    let config = lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(
        project_dir,
        lpm_runner::dotenv::vault_error(LpmError::Env),
    )?;
    let empty = std::collections::HashMap::new();
    match env_input {
        Some(input) => {
            let env_map = config.as_ref().map_or(&empty, |c| &c.env);
            let environments = config.as_ref().and_then(|c| c.environments.as_ref());
            let resolved = lpm_env::resolver::resolve_checked(input, env_map, environments)
                .map_err(|e| LpmError::Env(format!("invalid environment name: {e}")))?;
            Ok(Some(resolved.canonical))
        }
        None => Ok(None),
    }
}

/// Resolve an `--env` flag value to a canonical env name.
///
/// Returns `Err` if the flag was provided but the value is invalid.
/// Returns `Ok(None)` if no `--env` flag was provided (use default).
pub(super) fn resolve_env_from_flag(
    env_input: Option<&str>,
    project_dir: &std::path::Path,
) -> Result<(Option<String>, Option<lpm_runner::lpm_json::LpmJsonConfig>), LpmError> {
    let config = lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(|err| {
            err.into_lpm_error_with_read_fallback(lpm_runner::dotenv::vault_error(LpmError::Env))
        })?;
    let empty = std::collections::HashMap::new();
    match env_input {
        Some(input) => {
            let env_map = config.as_ref().map_or(&empty, |c| &c.env);
            let environments = config.as_ref().and_then(|c| c.environments.as_ref());
            let resolved = lpm_env::resolver::resolve_checked(input, env_map, environments)
                .map_err(|e| LpmError::Env(format!("invalid environment name: {e}")))?;
            Ok((Some(resolved.canonical), config))
        }
        None => Ok((None, config)),
    }
}

pub(super) fn vars_list(
    project_dir: &std::path::Path,
    env_name: Option<&str>,
    config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    reveal: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let env_label = env_name.unwrap_or("default");

    let stored =
        lpm_vault::try_get_all_environments_with_protection_for_env(project_dir, env_label)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;

    if stored.protection.is_protected() {
        let schema = config.and_then(|c| c.env_schema.as_ref());
        let classifier = super::protection::ProjectEnvClassifier::from_stored(&stored, schema);
        let brokered_entries = classifier
            .brokered_entries(env_label)
            .map_err(|_| super::protection::unreadable_brokered_mirror_error())?;
        let env_secrets = stored.values.get(env_label);
        let mut rows: Vec<(String, String, bool, Option<String>)> = Vec::with_capacity(
            env_secrets.map_or(0, HashMap::len) + brokered_entries.map_or(0, |m| m.len()),
        );
        if let Some(secrets) = env_secrets {
            for (key, value) in secrets {
                let (shown, is_hidden) = classifier.display_entry(env_label, key, value);
                rows.push((key.clone(), shown, is_hidden, None));
            }
        }
        if let Some(entries) = brokered_entries {
            for (key, entry) in entries {
                if !env_secrets.is_some_and(|secrets| secrets.contains_key(key)) {
                    let context = lpm_common::secret_mask::format_brokered_context(&entry.label);
                    rows.push((key.clone(), entry.hidden_form.clone(), true, Some(context)));
                }
            }
        }
        rows.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let any_hidden = rows.iter().any(|(_, _, is_hidden, _)| *is_hidden);
        if reveal && any_hidden {
            eprintln!("lpm: hidden values stay in LPM Vault; showing hidden forms");
        }
        if json_output {
            let mut values = serde_json::Map::with_capacity(rows.len());
            for (key, shown, _, _) in &rows {
                values.insert(key.clone(), serde_json::Value::String(shown.clone()));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "success": true,
                    "env": env_label,
                    "count": rows.len(),
                    "values": values,
                }))
                .expect("the env list should serialize")
            );
        } else if rows.is_empty() {
            output::info(&format!("No secrets in vault ({env_label})"));
            println!("  Run {} to add one", "lpm env set KEY".cyan());
        } else {
            output::info(&format!("Vault secrets — {} ({})", env_label, rows.len()));
            for (key, shown, is_hidden, context) in &rows {
                if let Some(context) = context {
                    println!(
                        "{}",
                        install_ui::terminal_line!(
                            "  {} = {} {}",
                            install_ui::bold(key),
                            install_ui::dim(shown),
                            install_ui::dim(context),
                        )
                    );
                } else if *is_hidden {
                    println!(
                        "{}",
                        install_ui::terminal_line!(
                            "  {} = {}",
                            install_ui::bold(key),
                            install_ui::dim(shown),
                        )
                    );
                } else {
                    println!(
                        "{}",
                        install_ui::terminal_line!("  {} = {}", install_ui::bold(key), shown)
                    );
                }
            }
        }
        return Ok(());
    }

    let empty = HashMap::new();
    let secrets = stored.values.get(env_label).unwrap_or(&empty);

    if json_output {
        let mut entries: Vec<(&str, &str)> = secrets
            .iter()
            .map(|(key, value)| {
                let shown = if reveal {
                    value.as_str()
                } else {
                    "••••••••"
                };
                (key.as_str(), shown)
            })
            .collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
        let listed = EnvListJson {
            env: env_label,
            entries: &entries,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&listed).expect("the env list should serialize")
        );
    } else if secrets.is_empty() {
        output::info(&format!("No secrets in vault ({env_label})"));
        println!("  Run {} to add one", "lpm env set KEY".cyan());
    } else {
        let mut keys: Vec<&String> = secrets.keys().collect();
        keys.sort();
        output::info(&format!("Vault secrets — {} ({})", env_label, keys.len()));
        for key in keys {
            if reveal {
                println!(
                    "{}",
                    install_ui::terminal_line!("  {} = {}", install_ui::bold(key), &secrets[key],)
                );
            } else {
                println!(
                    "{}",
                    install_ui::terminal_line!(
                        "  {} = {}",
                        install_ui::bold(key),
                        install_ui::dim("••••••••"),
                    )
                );
            }
        }
    }
    Ok(())
}

/// `env list --json`: the listed values under `values`, and for scripts
/// written before that envelope, each value under its own name too, unless
/// the name is one of the envelope's fields. It serializes from the borrowed
/// entries, so no value is copied before it's printed.
struct EnvListJson<'a> {
    env: &'a str,
    entries: &'a [(&'a str, &'a str)],
}

/// The envelope's own fields, which no listed key may take over.
const ENV_LIST_ENVELOPE: [&str; 4] = ["success", "env", "count", "values"];

impl serde::Serialize for EnvListJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let legacy = self
            .entries
            .iter()
            .filter(|(key, _)| !ENV_LIST_ENVELOPE.contains(key));
        let mut map =
            serializer.serialize_map(Some(ENV_LIST_ENVELOPE.len() + legacy.clone().count()))?;
        map.serialize_entry("success", &true)?;
        map.serialize_entry("env", self.env)?;
        map.serialize_entry("count", &self.entries.len())?;
        map.serialize_entry("values", &EnvListValues(self.entries))?;
        for (key, shown) in legacy {
            map.serialize_entry(key, shown)?;
        }
        map.end()
    }
}

struct EnvListValues<'a>(&'a [(&'a str, &'a str)]);

impl serde::Serialize for EnvListValues<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(key, shown)| (key, shown)))
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_env_from_flag;

    #[test]
    fn resolve_named_environment_rejects_malformed_lpm_json() {
        let project = tempfile::tempdir().expect("create temporary project");
        std::fs::write(
            project.path().join("lpm.json"),
            r#"{"env":{"prod":"production"}"#,
        )
        .expect("write malformed lpm.json");

        let result = resolve_env_from_flag(Some("prod"), project.path());

        assert!(
            result.is_err(),
            "named environment resolution must preserve lpm.json parse failures"
        );
    }
}
