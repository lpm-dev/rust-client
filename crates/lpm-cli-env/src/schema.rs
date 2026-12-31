use super::prelude::*;

pub(super) fn schema_definition(
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    match lpm_runner::lpm_json::resolve_effective_schema_definition(project_dir) {
        Ok(effective) => {
            if json_output {
                let (origins, group_origins, dependencies) = match effective.local.as_ref() {
                    Some(local) => (
                        serde_json::to_value(&local.origins).unwrap_or(serde_json::json!({})),
                        serde_json::to_value(&local.group_origins).unwrap_or(serde_json::json!({})),
                        local
                            .dependencies
                            .iter()
                            .map(|dependency| dependency.path.as_str())
                            .collect::<Vec<_>>(),
                    ),
                    None => (serde_json::json!({}), serde_json::json!({}), Vec::new()),
                };
                let mut payload = serde_json::json!({
                    "command": "env.schema",
                    "success": true,
                    "context": {"kind": "definition"},
                    "variables": effective.schema.len(),
                    "origins": origins,
                    "groupOrigins": group_origins,
                    "dependencies": dependencies,
                    "fingerprint": hex::encode(effective.fingerprint),
                    "diagnostics": [],
                });
                if effective.schema.strict_closure {
                    payload["strictClosure"] = serde_json::json!(true);
                }
                if let Some(meta) = effective
                    .contract_origins
                    .as_ref()
                    .filter(|meta| !meta.contributing_packages.is_empty())
                {
                    payload["workspaceDependencies"] =
                        serde_json::json!(meta.contributing_packages);
                    payload["declaredBy"] = serde_json::json!(meta.var_origins);
                }
                println!("{payload}");
            } else {
                let dep_count = effective
                    .local
                    .as_ref()
                    .map_or(0, |local| local.dependencies.len());
                let ws_count = effective
                    .contract_origins
                    .as_ref()
                    .map_or(0, |meta| meta.contributing_packages.len());
                if ws_count > 0 {
                    install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
                        "envSchema is valid ({} variables, {} imported files, {} workspace dependencies)",
                        effective.schema.len(),
                        dep_count,
                        ws_count
                    ));
                } else {
                    install_ui::done_line(lpm_cli_ui::install_ui::terminal_line!(
                        "envSchema is valid ({} variables, {} imported files)",
                        effective.schema.len(),
                        dep_count
                    ));
                }
            }
            Ok(())
        }
        Err(error) => {
            if json_output {
                let diagnostic = match &error {
                    lpm_runner::lpm_json::EffectiveSchemaError::Source(src) => {
                        serde_json::to_value(&src.diagnostic).unwrap_or(serde_json::json!({}))
                    }
                    lpm_runner::lpm_json::EffectiveSchemaError::ContractConflict(conflict) => {
                        serde_json::json!({
                            "code": conflict.code,
                            "phase": "compose",
                            "source": "lpm.json",
                            "pointer": "/envSchema",
                            "key": conflict.key,
                            "message": conflict.reason,
                            "packages": conflict.packages,
                        })
                    }
                    lpm_runner::lpm_json::EffectiveSchemaError::DependencyRead {
                        package,
                        message,
                    } => {
                        serde_json::json!({
                            "code": "env.dependency_schema_unreadable",
                            "phase": "compose",
                            "source": "lpm.json",
                            "pointer": "/envSchema",
                            "package": package,
                            "message": message,
                        })
                    }
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "command": "env.schema",
                        "success": false,
                        "context": {"kind": "definition"},
                        "diagnostics": [diagnostic],
                    })
                );
                Err(LpmError::ExitCode(1))
            } else {
                Err(LpmError::EnvValidation(error.to_string()))
            }
        }
    }
}

pub(super) fn vars_example(
    project_dir: &std::path::Path,
    env_input: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let config = lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(|err| err.into_lpm_error_with_read_fallback(LpmError::Env))?;

    let schema = config
        .as_ref()
        .and_then(|c| c.env_schema.as_ref())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            LpmError::Env(
                "no envSchema defined in lpm.json. Add an envSchema section first.".into(),
            )
        })?;

    // Resolve env name for the output filename — write path, use resolve_checked
    let (resolved_env, env_label, example_filename) = match env_input {
        Some(input) => {
            let empty = HashMap::new();
            let env_map = config.as_ref().map_or(&empty, |c| &c.env);
            let environments = config.as_ref().and_then(|c| c.environments.as_ref());
            let resolved = lpm_env::resolver::resolve_checked(input, env_map, environments)
                .map_err(|e| LpmError::Env(format!("invalid environment name: {e}")))?;
            let filename = format!(".env.{}.example", resolved.canonical);
            let label = resolved.canonical.clone();
            (Some(resolved), label, filename)
        }
        None => (None, "default".to_string(), ".env.example".to_string()),
    };

    // Generate the example content
    let mut content = lpm_env::generate_env_example(schema);

    // If --env is specified, add a header comment noting the environment
    if let Some(ref env) = resolved_env {
        let header = format!(
            "# Environment: {}{}\n#\n",
            env.canonical,
            env.alias
                .as_ref()
                .map(|a| format!(" (lpm run {a})"))
                .unwrap_or_default()
        );
        content = header + &content;
    }

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "variables": schema.len(),
                "environment": env_label,
                "filename": example_filename,
                "content": content,
            })
        );
        return Ok(());
    }

    let example_path = project_dir.join(&example_filename);
    lpm_common::write_file_atomic_with_options(
        &example_path,
        content.as_bytes(),
        lpm_common::AtomicWriteOptions::new().sync_file(),
    )
    .map_err(|e| LpmError::Env(format!("failed to write {example_filename}: {e}")))?;

    output::success_line(install_ui::terminal_line!(
        "generated {} ({} variables)",
        install_ui::bold(&example_filename),
        schema.len(),
    ));

    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI print keeps exposure, scope, and output options explicit"
)]
pub(super) fn vars_print(
    env_mode: Option<&str>,
    format: Option<lpm_env::PrintFormat>,
    schema_only: bool,
    client_only: bool,
    ci: bool,
    allow_missing_env: bool,
    scope: &super::arguments::Scope,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    if json_output && (ci || format.is_some_and(|format| format != lpm_env::PrintFormat::Json)) {
        return Err(LpmError::Env(
            "--json conflicts with --ci or a non-JSON --format".into(),
        ));
    }
    if ci {
        return super::ci::emit_project_env_for_ci(
            project_dir,
            env_mode,
            super::ci::CiEnvDestination::Stdout,
            allow_missing_env,
            false,
        );
    }
    let format = format.unwrap_or(if json_output {
        lpm_env::PrintFormat::Json
    } else {
        lpm_env::PrintFormat::Dotenv
    });
    let config = lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
        .map_err(|err| err.into_lpm_error_with_read_fallback(LpmError::Env))?;
    if (schema_only || client_only)
        && config
            .as_ref()
            .and_then(|config| config.env_schema.as_ref())
            .is_none_or(|schema| schema.is_empty())
    {
        return Err(LpmError::Env(
            "--schema-only and --client-only require a non-empty envSchema in lpm.json".into(),
        ));
    }

    let output = format_print_env(
        project_dir,
        env_mode,
        config.as_ref(),
        schema_only,
        client_only,
        allow_missing_env,
        format,
        scope,
    )?;
    println!("{output}");
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "print formatting needs config, filters, missing-env policy, format, and scope"
)]
fn format_print_env(
    project_dir: &std::path::Path,
    resolved_mode: Option<&str>,
    config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    schema_only: bool,
    client_only: bool,
    allow_missing_env: bool,
    format: lpm_env::PrintFormat,
    scope: &super::arguments::Scope,
) -> Result<String, LpmError> {
    // GitHub Actions' format is for a workflow, which takes team values only,
    // as `--ci` does.
    let overrides = if format == lpm_env::PrintFormat::GithubActions {
        lpm_runner::dotenv::OverridePolicy::Exclude
    } else {
        lpm_runner::dotenv::OverridePolicy::Apply
    };
    let (resolved, inherited_outer) =
        lpm_runner::dotenv::resolve_execution_environment(project_dir, resolved_mode, config)?;
    let composed =
        lpm_runner::dotenv::load_project_env_for_resolved_with_context_and_missing_policy(
            project_dir,
            &resolved,
            resolved_mode,
            config,
            scope.stage.unwrap_or_default(),
            scope.service.as_deref(),
            overrides,
            Some(allow_missing_env || inherited_outer),
        )?;
    // Every format is machine-readable, so overridden keys are reported on
    // stderr, never marked in the output, under the environment's own name
    // as runs report it.
    let environment = resolved.canonical;
    let schema = config.and_then(|c| c.env_schema.as_ref());
    let filter = schema.filter(|_| schema_only || client_only);
    let shown = |rule: &lpm_env::EnvVarRule| !client_only || rule.client;
    match filter {
        Some(schema) => lpm_runner::dotenv::announce_personal_overrides_of(
            &composed,
            &environment,
            schema
                .vars
                .iter()
                .filter(|(_, rule)| shown(rule))
                .map(|(key, _)| key.as_str()),
        ),
        None => lpm_runner::dotenv::announce_personal_overrides(&composed, &environment),
    }
    // Collect secret keys for masking
    let secret_keys: std::collections::HashSet<String> = schema
        .map(|s| {
            s.vars
                .iter()
                .filter(|(_, rule)| rule.secret)
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();

    if composed.protection().is_protected() {
        let include_rule: Option<&dyn Fn(&lpm_env::EnvVarRule) -> bool> =
            (schema_only || client_only).then_some(&shown as &dyn Fn(&lpm_env::EnvVarRule) -> bool);
        let brokered_env = composed.values_environment().unwrap_or(&environment);
        let out = super::protection::format_protected_env_output(
            composed.vars(),
            composed.protection(),
            composed.brokered(),
            brokered_env,
            |key, value| composed.is_value_hidden(key, value),
            schema,
            lpm_env::EvalContext {
                environment: &environment,
                stage: scope.stage.unwrap_or_default(),
                service: scope.service.as_deref(),
            },
            include_rule,
            format,
            &secret_keys,
        )?;
        super::protection::note_omitted_hidden_keys(&out.omitted_keys);
        return Ok(out.rendered);
    }

    let mut env_vars = composed.into_vars();
    if let Some(schema) = filter {
        env_vars.retain(|key, _| schema.vars.get(key).is_some_and(shown));
    }

    lpm_env::try_format_env(&env_vars, format, &secret_keys).map_err(LpmError::Env)
}

fn check_environments(
    env_input: Option<&str>,
    config: Option<&lpm_runner::lpm_json::LpmJsonConfig>,
    load_inventory: impl FnOnce() -> Result<HashMap<String, HashMap<String, String>>, LpmError>,
) -> Result<Vec<lpm_env::ResolvedEnv>, LpmError> {
    let empty_env_map = std::collections::HashMap::new();
    let all_envs = if let Some(env_input) = env_input {
        vec![lpm_runner::dotenv::resolve_project_environment(
            Some(env_input),
            config,
        )?]
    } else {
        let vault_envs = load_inventory()?;
        lpm_env::resolver::list_all(
            config.map_or(&empty_env_map, |c| &c.env),
            config.and_then(|c| c.environments.as_ref()),
            &vault_envs,
        )
    };
    Ok(all_envs)
}

pub(super) fn vars_check(
    project_dir: &std::path::Path,
    env_input: Option<&str>,
    scope: &super::arguments::Scope,
    json_output: bool,
) -> Result<(), LpmError> {
    let lpm_config =
        lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
            .map_err(|err| err.into_lpm_error_with_read_fallback(LpmError::Env))?;
    let contract_origins = lpm_config
        .as_ref()
        .and_then(|config| config.env_contract_origins.as_ref());

    let schema = lpm_config
        .as_ref()
        .and_then(|config| config.env_schema.as_ref())
        .filter(|s| !s.is_empty() || s.strict_closure)
        .ok_or_else(|| {
            LpmError::Env(
                "no envSchema defined in lpm.json. Add an envSchema section first.".into(),
            )
        })?;

    // One read of the vault lists its environments and gives each one's
    // values to the loads below, instead of a read per environment.
    let env_access = lpm_runner::env_access::EnvAccessScope::default();
    let _env_access_binding = env_access.bind();
    let all_envs = match env_input {
        Some(_) => check_environments(env_input, lpm_config.as_ref(), || Ok(HashMap::new()))?,
        None => lpm_runner::dotenv::read_vault_environments_for_run(
            project_dir,
            lpm_runner::dotenv::OverridePolicy::Apply,
            |names| {
                let empty_env_map = HashMap::new();
                let config = lpm_config.as_ref();
                lpm_env::resolver::list_all_from_vault_names(
                    config.map_or(&empty_env_map, |c| &c.env),
                    config.and_then(|c| c.environments.as_ref()),
                    names.iter().copied(),
                )
            },
        )
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?
        .unwrap_or_default(),
    };
    struct CheckedCharacterWarning {
        stored: lpm_runner::dotenv::StoredValueCharacters,
        hidden: bool,
    }
    struct Checked {
        name: String,
        total: usize,
        errors: Vec<lpm_env::ValidationError>,
        /// For each error, whether a personal override caused it.
        from_overrides: Vec<bool>,
        ignored: Vec<String>,
        characters: Vec<CheckedCharacterWarning>,
    }
    let mut results: Vec<Checked> = Vec::with_capacity(all_envs.len());
    let mut all_valid = true;
    let validator = lpm_env::EnvValidator::new(schema);
    for environment in &all_envs {
        if lpm_env::resolver::validate_env_name(&environment.canonical).is_err() {
            all_valid = false;
            results.push(Checked {
                name: environment.canonical.clone(),
                total: schema.len(),
                errors: vec![lpm_env::ValidationError {
                    key: "env.name".into(),
                    kind: lpm_env::ValidationErrorKind::InvalidEnvironmentName {
                        canonical: environment.canonical.clone(),
                        alias: environment.alias.clone(),
                    },
                    description: None,
                    is_secret: false,
                }],
                from_overrides: vec![false],
                ignored: Vec::new(),
                characters: Vec::new(),
            });
            continue;
        }
        let (checked, ignored) = lpm_runner::dotenv::collect_ignored_env_names(|| {
            let layers =
                lpm_runner::dotenv::load_project_env_layers_for_resolved_with_missing_policy(
                    project_dir,
                    environment,
                    lpm_config.as_ref(),
                    lpm_runner::dotenv::OverridePolicy::Apply,
                    Some(true),
                )?;
            let raw_characters = layers.stored_value_characters();
            let mut composed = layers.compose(lpm_config.as_ref(), scope.service.as_deref())?;
            let characters: Vec<CheckedCharacterWarning> = raw_characters
                .into_iter()
                .map(|stored| {
                    let current_value =
                        lpm_runner::dotenv::env_map_get(composed.vars(), &stored.key)
                            .map_or("", String::as_str);
                    let hidden = composed.is_value_hidden(&stored.key, current_value);
                    CheckedCharacterWarning { stored, hidden }
                })
                .collect();
            let verdict = composed.evaluate(
                Some(&validator),
                lpm_env::EvalContext {
                    environment: &environment.canonical,
                    stage: scope.stage.unwrap_or_default(),
                    service: scope.service.as_deref(),
                },
            )?;
            Ok::<_, LpmError>((verdict.errors, verdict.from_overrides, characters))
        });
        let (errors, from_overrides, characters) = checked?;
        all_valid &= errors.is_empty();
        results.push(Checked {
            name: environment.canonical.clone(),
            total: schema.len(),
            errors,
            from_overrides,
            ignored,
            characters,
        });
    }

    if json_output {
        let json_results: Vec<serde_json::Value> = results
            .iter()
            .map(|Checked { name, total, errors, from_overrides, ignored, characters }| {
                let value_warnings: Vec<serde_json::Value> = characters
                    .iter()
                    .map(|entry| {
                        if entry.hidden {
                            serde_json::json!({
                                "key": entry.stored.key,
                                "hidden": true,
                                "has_invisible_characters": true,
                                "personal_override": entry.stored.personal_override,
                            })
                        } else {
                            let mut warning = super::characters::json(
                                &entry.stored.key,
                                &entry.stored.characters,
                            );
                            warning["personal_override"] =
                                serde_json::json!(entry.stored.personal_override);
                            warning
                        }
                    })
                    .collect();
                serde_json::json!({
                    "environment": name,
                    "total": total,
                    "valid": valid_variable_count(schema, errors),
                    "ignored": ignored,
                    "value_warnings": value_warnings,
                    "errors": errors.iter().zip(from_overrides).map(|(e, caused)| {
                        let message = e.to_string();
                        let mut diagnostic = serde_json::json!({"key": e.key, "error": message});
                        if let lpm_env::ValidationErrorKind::GroupViolation { group, mode } = &e.kind {
                            diagnostic["group"] = serde_json::json!(group);
                            diagnostic["mode"] = serde_json::json!(mode);
                        }
                        if *caused {
                            diagnostic["personalOverride"] = serde_json::json!(true);
                        }
                        if let Some(origins) = contract_origins.and_then(|meta| {
                            if let lpm_env::ValidationErrorKind::GroupViolation { group, .. } = &e.kind {
                                meta.group_origins.get(group)
                            } else {
                                meta.var_origins
                                    .get(&e.key)
                                    .or_else(|| meta.group_origins.get(&e.key))
                            }
                        }) {
                            diagnostic["declaredBy"] = serde_json::json!(origins);
                        }
                        diagnostic
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        let mut envelope = serde_json::json!({
            "success": all_valid,
            "environments": json_results,
        });
        if let Some(meta) = contract_origins
            && !meta.contributing_packages.is_empty()
        {
            envelope["workspaceDependencies"] = serde_json::json!(meta.contributing_packages);
        }
        println!("{envelope}");
        return if all_valid {
            Ok(())
        } else {
            Err(LpmError::ExitCode(1))
        };
    }

    println!();
    for Checked {
        name,
        total,
        errors,
        from_overrides,
        ignored,
        characters,
    } in &results
    {
        let valid = valid_variable_count(schema, errors);
        if errors.is_empty() {
            println!(
                "{}",
                install_ui::terminal_line!(
                    "  {}  {}  {}/{} valid",
                    install_ui::bold(name),
                    install_ui::green("✓"),
                    valid,
                    total,
                )
            );
        } else {
            println!(
                "{}",
                install_ui::terminal_line!(
                    "  {}  {}  {}/{} valid",
                    install_ui::bold(name),
                    install_ui::red("✗"),
                    valid,
                    total,
                )
            );
            for (error, caused) in errors.iter().zip(from_overrides) {
                let origin_suffix = contract_origins
                    .and_then(|meta| {
                        if let lpm_env::ValidationErrorKind::GroupViolation { group, .. } =
                            &error.kind
                        {
                            meta.group_origins.get(group)
                        } else {
                            meta.var_origins
                                .get(&error.key)
                                .or_else(|| meta.group_origins.get(&error.key))
                        }
                    })
                    .filter(|pkgs| !pkgs.is_empty())
                    .map(|pkgs| {
                        let safe: Vec<String> = pkgs
                            .iter()
                            .map(|p| lpm_common::sanitize_terminal_inline(p).into_owned())
                            .collect();
                        format!(" (declared by {})", safe.join(", "))
                    })
                    .unwrap_or_default();
                if *caused {
                    println!(
                        "    {} {}{}",
                        install_ui::red(&error.to_string()),
                        install_ui::dim(&format!(
                            "(from a personal override on {})",
                            lpm_runner::dotenv::THIS_MACHINE
                        )),
                        install_ui::dim(&origin_suffix)
                    );
                } else if origin_suffix.is_empty() {
                    println!("    {}", install_ui::red(&error.to_string()));
                } else {
                    println!(
                        "    {}{}",
                        install_ui::red(&error.to_string()),
                        install_ui::dim(&origin_suffix)
                    );
                }
            }
        }
        if !ignored.is_empty() {
            println!(
                "    {}",
                install_ui::yellow(&lpm_runner::dotenv::ignored_env_note(ignored))
            );
        }
        for entry in characters {
            let stored = &entry.stored;
            let heading = if stored.personal_override {
                format!(
                    "{} (a personal override on {}) has characters that are hard to see",
                    stored.key,
                    lpm_runner::dotenv::THIS_MACHINE
                )
            } else {
                format!("{} has characters that are hard to see", stored.key)
            };
            println!("    {}", install_ui::yellow(&heading));
            if !entry.hidden {
                for line in super::characters::lines(&stored.characters) {
                    println!("{}", install_ui::terminal_line!("      {}", line));
                }
            }
        }
    }
    println!();

    if all_valid {
        output::success("all environments valid");
    } else {
        return Err(LpmError::EnvValidation(
            "one or more environments have missing or invalid variables".into(),
        ));
    }

    Ok(())
}

/// Validate vault secrets against .env.example.
pub(super) fn vars_validate(
    project_dir: &std::path::Path,
    strict: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    let example_path = project_dir.join(".env.example");
    if !example_path.exists() {
        return Err(LpmError::Env(
            "no .env.example found. Create one with the required variable names.".into(),
        ));
    }

    let content =
        lpm_common::read_text_file_capped(&example_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)?;

    // The key names, in file order, read as `env import` and `lpm run` read
    // the file.
    let mut seen = std::collections::HashSet::new();
    let required_keys: Vec<String> = lpm_vault::parse_env_entries(&content)
        .into_iter()
        .map(|(key, _)| key)
        .filter(|key| seen.insert(key.clone()))
        .collect();

    let secrets = lpm_vault::try_get_all(project_dir)
        .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;

    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut extra = Vec::new();

    for key in &required_keys {
        if secrets.contains_key(key) {
            present.push(key.as_str());
        } else {
            missing.push(key.as_str());
        }
    }

    if strict {
        let required_set: std::collections::HashSet<&str> =
            required_keys.iter().map(|s| s.as_str()).collect();
        for key in secrets.keys() {
            if !required_set.contains(key.as_str()) {
                extra.push(key.as_str());
            }
        }
        extra.sort_unstable();
    }

    let valid = missing.is_empty() && (!strict || extra.is_empty());

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "success": valid,
                "required": required_keys.len(),
                "present": present,
                "missing": missing,
                "extra": extra,
                "valid": valid,
            })
        );
        return if valid {
            Ok(())
        } else {
            Err(LpmError::ExitCode(1))
        };
    }

    println!();
    println!("  Validating against {}", ".env.example".bold());
    println!();

    for key in &present {
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} {} {}",
                install_ui::green("✓"),
                install_ui::bold(key),
                install_ui::green("set"),
            )
        );
    }
    for key in &missing {
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} {} {}",
                install_ui::red("✗"),
                install_ui::bold(key),
                install_ui::red("missing"),
            )
        );
    }
    for key in &extra {
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} {} {}",
                install_ui::yellow("!"),
                install_ui::bold(key),
                install_ui::yellow("not in .env.example (extra)"),
            )
        );
    }

    println!();
    if valid {
        output::success(&format!(
            "all {} required variables are set",
            required_keys.len()
        ));
    } else if !missing.is_empty() {
        let missing_keys = missing.join(" ");
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} of {} required variables are missing",
                install_ui::red(&missing.len().to_string()),
                required_keys.len(),
            )
        );
        println!(
            "{}",
            install_ui::terminal_line!(
                "  Fix: {}",
                install_ui::cyan(&format!("lpm env set {missing_keys}")),
            )
        );
    }

    if strict && !extra.is_empty() {
        let extra_list = extra.join(" ");
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} extra variables are not declared in .env.example",
                install_ui::red(&extra.len().to_string()),
            )
        );
        println!(
            "{}",
            install_ui::terminal_line!(
                "  Fix: remove them with {} or add them to .env.example",
                install_ui::cyan(&format!("lpm env delete {extra_list}")),
            )
        );
    }

    if valid {
        Ok(())
    } else {
        Err(LpmError::ExitCode(1))
    }
}

pub(super) fn valid_variable_count(
    schema: &lpm_env::EnvSchema,
    errors: &[lpm_env::ValidationError],
) -> usize {
    if errors.iter().any(|error| error.key == "env.name") {
        return 0;
    }
    let failed: std::collections::HashSet<&str> = errors
        .iter()
        .filter_map(|error| {
            schema
                .vars
                .contains_key(&error.key)
                .then_some(error.key.as_str())
        })
        .collect();
    schema.len() - failed.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_checks_do_not_decode_the_environment_inventory() {
        let called = std::cell::Cell::new(false);
        let selected = check_environments(Some("production"), None, || {
            called.set(true);
            Ok(HashMap::new())
        })
        .unwrap();
        assert_eq!(selected[0].canonical, "production");
        assert!(!called.get());
    }

    #[test]
    fn client_print_uses_one_manifest_snapshot_for_defaults_and_filtering() {
        let project = tempfile::tempdir().unwrap();
        let path = project.path().join("lpm.json");
        std::fs::write(&path, r#"{"envSchema":{"clientPrefixes":["APP_"],"vars":{"APP_TOKEN":{"client":true,"default":"public-fixture"}}}}"#).unwrap();
        let config = lpm_runner::lpm_json::read_lpm_json(project.path())
            .unwrap()
            .unwrap();
        std::fs::write(
            path,
            r#"{"envSchema":{"vars":{"APP_TOKEN":{"secret":true}}}}"#,
        )
        .unwrap();
        let printed = format_print_env(
            project.path(),
            None,
            Some(&config),
            false,
            true,
            false,
            lpm_env::PrintFormat::Json,
            &super::super::arguments::Scope {
                stage: None,
                service: None,
            },
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&printed).unwrap(),
            serde_json::json!({"APP_TOKEN":"public-fixture"})
        );
    }
}
