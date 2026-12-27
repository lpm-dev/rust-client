use crate::commands::registry_reads::{
    normalize_package_version_input, prepare_direct_read_context,
    revalidate_routed_package_metadata,
};
use crate::install_ui;
use lpm_common::LpmError;
use lpm_registry::{PackageMetadataFetchTimings, RegistryClient};
use std::path::Path;

pub async fn run(
    client: &RegistryClient,
    project_dir: &Path,
    package: &str,
    version: Option<&str>,
    json_output: bool,
    verbose: bool,
) -> Result<(), LpmError> {
    let (package, version) = normalize_package_version_input("info", package, version)?;
    let context = prepare_direct_read_context(client, project_dir, package, json_output)?;
    let (_package_ref, result) = revalidate_routed_package_metadata(&context, package).await?;
    let metadata = result.metadata;
    let cache = result.timings;
    let version_key = match version {
        Some(spec) => Some(metadata.resolve_version_spec(spec)?),
        None => metadata.latest_version_tag().map(str::to_string),
    };
    let selected_version = match version_key.as_deref() {
        Some(key) => {
            let selected = metadata
                .version(key)
                .ok_or_else(|| unlisted_version(package, key, version.is_none()))?;
            if selected.version != key {
                return Err(LpmError::Registry(format!(
                    "inconsistent version metadata for {package}@{key}: entry declares {}",
                    selected.version
                )));
            }
            Some(selected)
        }
        None => None,
    };

    if json_output {
        let mut json = serde_json::to_value(&metadata)?;
        if let Some(obj) = json.as_object_mut() {
            obj.insert("success".to_string(), serde_json::Value::Bool(true));
            obj.insert(
                "selected_version".to_string(),
                serde_json::json!(version_key),
            );
            obj.insert("_cache".to_string(), cache_diagnostics_json(cache));
        }
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }

    println!(
        "{}",
        crate::install_ui::terminal_line!("{}", install_ui::bold(&metadata.name))
    );

    if verbose {
        print_field("metadata", &cache_diagnostics_text(cache));
    }

    if let Some(desc) = &metadata.description
        && !desc.is_empty()
    {
        print_field("description", desc);
    }

    if let Some(ver) = selected_version {
        print_field("version", &ver.version);

        if let Some(reason) = ver.deprecation_message() {
            print_field_value("deprecated", install_ui::yellow(reason));
        }

        if let Some(eco) = &ver.ecosystem {
            print_field("ecosystem", eco);
        }

        if let Some(integrity) = ver.integrity_or_shasum() {
            print_field("integrity", &short_integrity(integrity.as_ref()));
        }

        if !ver.dependencies.is_empty() {
            println!();
            println!("{}", install_ui::section("dependencies"));
            print_name_value_rows(&ver.dependencies);
        }

        if !ver.peer_dependencies.is_empty() {
            println!();
            println!("{}", install_ui::section("peer dependencies"));
            print_name_value_rows(&ver.peer_dependencies);
        }
    } else {
        print_field(
            "version",
            "No default version. Use --version to select a version.",
        );
    }

    if let Some(mode) = &metadata.distribution_mode {
        print_field("distribution", mode);
    }

    if let Some(downloads) = metadata.downloads {
        print_field("downloads", &downloads.to_string());
    }

    // All versions
    let mut versions: Vec<&str> = metadata.version_list();
    versions.sort();
    if !versions.is_empty() {
        println!();
        println!(
            "{}",
            install_ui::section(&format!("versions ({})", versions.len()))
        );
        let latest = metadata.latest_version_tag().unwrap_or("");
        for v in &versions {
            let is_deprecated = is_version_deprecated(&metadata, v);
            if *v == latest && is_deprecated {
                println!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "  {:<12} {} {}",
                        v,
                        install_ui::status_ok("(latest)"),
                        install_ui::yellow("(deprecated)")
                    )
                );
            } else if *v == latest {
                println!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "  {:<12} {}",
                        v,
                        install_ui::status_ok("(latest)")
                    )
                );
            } else if is_deprecated {
                println!(
                    "{}",
                    crate::install_ui::terminal_line!(
                        "  {:<12} {}",
                        install_ui::dim(v),
                        install_ui::yellow("(deprecated)")
                    )
                );
            } else {
                println!(
                    "{}",
                    crate::install_ui::terminal_line!("  {}", install_ui::dim(v))
                );
            }
        }
    }

    if let Some(key) = version_key.as_deref()
        && let Some(time) = metadata.time.get(key)
    {
        println!();
        print_field("published", time);
    }

    println!();
    install_ui::done("Loaded package metadata");
    Ok(())
}

fn is_version_deprecated(metadata: &lpm_registry::PackageMetadata, version: &str) -> bool {
    metadata
        .versions
        .get(version)
        .is_some_and(|ver| ver.deprecation_message().is_some())
}

fn cache_status(timings: PackageMetadataFetchTimings) -> &'static str {
    if timings.not_modified {
        "revalidated"
    } else if timings.cache_hit {
        "cache_hit"
    } else {
        "fetched"
    }
}

fn cache_diagnostics_json(timings: PackageMetadataFetchTimings) -> serde_json::Value {
    serde_json::json!({
        "status": cache_status(timings),
        "age_seconds": timings.cache_age_seconds,
        "network_request": !timings.cache_hit,
        "not_modified": timings.not_modified,
    })
}

fn cache_diagnostics_text(timings: PackageMetadataFetchTimings) -> String {
    match (cache_status(timings), timings.cache_age_seconds) {
        ("revalidated", Some(age)) => {
            format!("revalidated cached metadata (HTTP 304, prior age {age}s)")
        }
        ("revalidated", None) => "revalidated cached metadata (HTTP 304)".to_string(),
        ("cache_hit", Some(age)) => format!("local cache hit ({age}s old)"),
        ("cache_hit", None) => "local cache hit".to_string(),
        (_, _) => "fetched current metadata from the registry".to_string(),
    }
}

fn print_field(label: &'static str, value: &str) {
    print_field_value(label, value);
}

fn print_field_value<V: install_ui::TerminalValue>(label: &'static str, value: V) {
    println!(
        "{}",
        crate::install_ui::terminal_line!(
            "  {} {}",
            install_ui::dim(&format!("{label:<12}")),
            value
        )
    );
}

fn print_name_value_rows(values: &std::collections::HashMap<String, String>) {
    let mut rows: Vec<_> = values.iter().collect();
    rows.sort_by_key(|(left, _)| *left);
    let width = rows.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    for (name, value) in rows {
        let name = format!("{name:<width$}");
        println!(
            "{}",
            crate::install_ui::terminal_line!("  {}  {}", name, install_ui::dim(value),)
        );
    }
}

fn short_integrity(integrity: &str) -> String {
    const MAX_CHARS: usize = 30;
    const TAIL_CHARS: usize = 6;

    if integrity.chars().count() <= MAX_CHARS {
        return integrity.to_string();
    }

    let head_chars = MAX_CHARS - TAIL_CHARS - 1;
    let mut short = String::with_capacity(MAX_CHARS);
    short.extend(integrity.chars().take(head_chars));
    short.push('…');
    let tail_start = integrity.chars().count().saturating_sub(TAIL_CHARS);
    short.extend(integrity.chars().skip(tail_start));
    short
}

/// The error for a version the metadata doesn't list. Asked for by name,
/// it's missing, and listing the published versions helps; reached through
/// the `latest` tag, the registry contradicts itself, and running bare
/// `lpm info` again would only fail the same way.
fn unlisted_version(package: &str, version: &str, from_latest_tag: bool) -> LpmError {
    if from_latest_tag {
        LpmError::Registry(format!(
            "the registry's `latest` tag for {package} names {version}, which its metadata doesn't list"
        ))
    } else {
        LpmError::NotFound(format!(
            "version {version} not found for {package}. Run `lpm info {package}` to see its published versions."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dangling_latest_tag_does_not_send_you_back_to_the_same_command() {
        let dangling = unlisted_version("tool", "9.9.9", true);
        assert_eq!(dangling.error_code(), "registry");
        assert!(!dangling.to_string().contains("Run `lpm info tool`"));

        let missing = unlisted_version("tool", "9.9.9", false);
        assert_eq!(missing.error_code(), "not_found");
        assert!(missing.to_string().contains("Run `lpm info tool`"));
    }

    #[test]
    fn cache_diagnostics_expose_conditional_revalidation() {
        let diagnostics = cache_diagnostics_json(PackageMetadataFetchTimings {
            not_modified: true,
            cache_age_seconds: Some(143),
            ..PackageMetadataFetchTimings::default()
        });

        assert_eq!(
            diagnostics,
            serde_json::json!({
                "status": "revalidated",
                "age_seconds": 143,
                "network_request": true,
                "not_modified": true,
            })
        );
    }

    #[test]
    fn version_metadata_deprecation_message_prefers_non_empty_reason_and_falls_back_to_status() {
        let with_reason = lpm_registry::VersionMetadata {
            deprecated: Some(serde_json::Value::String("use v2 instead".into())),
            ..Default::default()
        };
        assert_eq!(with_reason.deprecation_message(), Some("use v2 instead"));

        let bool_only = lpm_registry::VersionMetadata {
            deprecated: Some(serde_json::Value::Bool(true)),
            ..Default::default()
        };
        assert_eq!(bool_only.deprecation_message(), Some("deprecated"));

        let status_only = lpm_registry::VersionMetadata {
            publication_status: Some("deprecated".into()),
            ..Default::default()
        };
        assert_eq!(status_only.deprecation_message(), Some("deprecated"));

        let active = lpm_registry::VersionMetadata::default();
        assert_eq!(active.deprecation_message(), None);
    }

    #[test]
    fn version_list_marks_publication_status_deprecated_consistently_with_header() {
        let metadata: lpm_registry::PackageMetadata = serde_json::from_value(serde_json::json!({
            "name": "demo",
            "versions": {
                "1.0.0": {
                    "name": "demo",
                    "version": "1.0.0",
                    "publicationStatus": "deprecated"
                },
                "2.0.0": {
                    "name": "demo",
                    "version": "2.0.0",
                    "deprecated": "superseded"
                },
                "3.0.0": {
                    "name": "demo",
                    "version": "3.0.0"
                }
            }
        }))
        .expect("valid test metadata");

        assert!(is_version_deprecated(&metadata, "1.0.0"));
        assert!(is_version_deprecated(&metadata, "2.0.0"));
        assert!(!is_version_deprecated(&metadata, "3.0.0"));
        assert!(!is_version_deprecated(&metadata, "4.0.0"));
    }
}
