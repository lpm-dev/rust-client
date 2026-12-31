use crate::commands::registry_reads::{
    fetch_routed_single_version_metadata, normalize_package_version_input,
    prepare_direct_read_context, revalidate_routed_full_package_metadata,
    revalidate_routed_package_metadata,
};
use crate::install_ui;
use lpm_common::LpmError;
use lpm_registry::{FullPackageMetadataOutcome, PackageMetadataFetchTimings, RegistryClient};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

const DEFAULT_VERSION_DISPLAY_LIMIT: usize = 20;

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
    let (_package_ref, outcome) =
        revalidate_routed_full_package_metadata(&context, package).await?;
    let (mut metadata, cache, fell_back_to_abbreviated) = match outcome {
        FullPackageMetadataOutcome::Full(result) => (result.metadata, result.timings, false),
        FullPackageMetadataOutcome::ExceededSizeCap => {
            let (_pkg_ref, abbrev) = revalidate_routed_package_metadata(&context, package).await?;
            (abbrev.metadata, abbrev.timings, true)
        }
    };
    let version_key = match version {
        Some(spec) => Some(metadata.resolve_version_spec_for_lookup(spec, "info")?),
        None => metadata.latest_version_tag().map(str::to_string),
    };
    if fell_back_to_abbreviated
        && let Some(key) = version_key.as_deref()
        && let Ok(single) = fetch_routed_single_version_metadata(&context, package, key).await
    {
        if let Some(full_ver) = single.versions.get(key) {
            if metadata.description.is_none() {
                metadata.description = full_ver.description.clone();
            }
            if metadata.license.is_none() {
                metadata.license = full_ver.license().map(str::to_string);
            }
            if metadata.homepage.is_none() {
                metadata.homepage = full_ver.homepage().map(str::to_string);
            }
            metadata.versions.insert(key.to_string(), full_ver.clone());
        }
        for (ver, ts) in single.time {
            metadata.time.entry(ver).or_insert(ts);
        }
    }
    let selected_version = match version_key.as_deref() {
        Some(key) => {
            let from_latest_tag = version.is_none()
                || (version == Some("latest")
                    && metadata.dist_tags.get("latest").map(String::as_str) == Some(key));
            let selected = metadata
                .version(key)
                .ok_or_else(|| unlisted_version(package, key, from_latest_tag))?;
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

    if let Some(desc) = selected_version
        .and_then(|v| v.description.as_deref())
        .or(metadata.description.as_deref())
        && !desc.is_empty()
    {
        print_field("description", desc);
    }

    if let Some(ver) = selected_version {
        print_field("version", &ver.version);

        if let Some(reason) = ver.deprecation_message() {
            print_field_value("deprecated", install_ui::yellow(reason));
        }

        if let Some(license) = ver.license().or(metadata.license.as_deref())
            && !license.is_empty()
        {
            print_field("license", license);
        }

        if let Some(homepage) = ver.homepage().or(metadata.homepage.as_deref())
            && !homepage.is_empty()
        {
            print_field("homepage", homepage);
        }

        if let Some(eco) = &ver.ecosystem {
            print_field("ecosystem", eco);
        }

        if let Some(integrity) = ver.integrity_or_shasum() {
            print_field("integrity", &short_integrity(integrity.as_ref()));
        }

        if let Some(bin) = ver.bin_entries() {
            println!();
            println!("{}", install_ui::section("bin"));
            print_name_value_rows(bin);
        }

        if !ver.dependencies.is_empty() {
            println!();
            println!("{}", install_ui::section("dependencies"));
            print_name_value_rows(&ver.dependencies);
        }

        if !ver.dev_dependencies.is_empty() {
            println!();
            println!("{}", install_ui::section("dev dependencies"));
            print_name_value_rows(&ver.dev_dependencies);
        }

        if !ver.peer_dependencies.is_empty() {
            println!();
            println!("{}", install_ui::section("peer dependencies"));
            print_name_value_rows(&ver.peer_dependencies);
        }
    } else {
        if let Some(license) = metadata.license.as_deref()
            && !license.is_empty()
        {
            print_field("license", license);
        }
        if let Some(homepage) = metadata.homepage.as_deref()
            && !homepage.is_empty()
        {
            print_field("homepage", homepage);
        }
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

    let sorted_versions = sort_versions_semver(metadata.version_list());
    if !sorted_versions.is_empty() {
        let (shown_versions, omitted_count) =
            select_display_versions(&sorted_versions, &metadata.dist_tags, verbose);
        let tags_by_version = dist_tags_by_version(&metadata.dist_tags);
        println!();
        println!(
            "{}",
            install_ui::section(&format!("versions ({})", sorted_versions.len()))
        );
        if omitted_count > 0 {
            println!(
                "{}",
                crate::install_ui::terminal_line!(
                    "  {}",
                    install_ui::dim(&format!(
                        "... and {omitted_count} older versions (pass --verbose or --json for all)"
                    ))
                )
            );
        }
        let latest = metadata.latest_version_tag().unwrap_or("");
        for v in &shown_versions {
            let is_deprecated = is_version_deprecated(&metadata, v);
            let extra_tags: Vec<&str> = tags_by_version
                .get(*v)
                .map(|tags| {
                    tags.iter()
                        .copied()
                        .filter(|tag| *tag != "latest")
                        .collect()
                })
                .unwrap_or_default();
            let mut suffixes = Vec::new();
            if *v == latest {
                suffixes.push(install_ui::status_ok("(latest)"));
            }
            for tag in extra_tags {
                suffixes.push(install_ui::dim(&format!("({tag})")));
            }
            if is_deprecated {
                suffixes.push(install_ui::yellow("(deprecated)"));
            }
            let mut line = if suffixes.is_empty() {
                crate::install_ui::terminal_line!("  {}", install_ui::dim(v))
            } else if *v == latest {
                crate::install_ui::terminal_line!("  {:<12}", v)
            } else {
                crate::install_ui::terminal_line!("  {}", install_ui::dim(&format!("{v:<12}")))
            };
            for suffix in suffixes {
                line = crate::install_ui::terminal_line!("{} {}", line, suffix);
            }
            println!("{line}");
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

fn sort_versions_semver(mut versions: Vec<&str>) -> Vec<&str> {
    versions.sort_by(
        |a, b| match (lpm_semver::Version::parse(a), lpm_semver::Version::parse(b)) {
            (Ok(va), Ok(vb)) => va.cmp(&vb).then_with(|| a.cmp(b)),
            (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
            (Err(_), Ok(_)) => std::cmp::Ordering::Less,
            (Err(_), Err(_)) => a.cmp(b),
        },
    );
    versions
}

fn select_display_versions<'a>(
    sorted_versions: &[&'a str],
    dist_tags: &std::collections::HashMap<String, String>,
    verbose: bool,
) -> (Vec<&'a str>, usize) {
    if verbose || sorted_versions.len() <= DEFAULT_VERSION_DISPLAY_LIMIT {
        return (sorted_versions.to_vec(), 0);
    }
    let tail_start = sorted_versions
        .len()
        .saturating_sub(DEFAULT_VERSION_DISPLAY_LIMIT);
    let tagged: HashSet<&str> = dist_tags.values().map(String::as_str).collect();
    let shown: Vec<&'a str> = sorted_versions
        .iter()
        .enumerate()
        .filter_map(|(idx, version)| {
            if idx >= tail_start || tagged.contains(*version) {
                Some(*version)
            } else {
                None
            }
        })
        .collect();
    let omitted = sorted_versions.len().saturating_sub(shown.len());
    (shown, omitted)
}

fn dist_tags_by_version<'a>(
    dist_tags: &'a std::collections::HashMap<String, String>,
) -> BTreeMap<&'a str, Vec<&'a str>> {
    let mut map: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for (tag, version) in dist_tags {
        map.entry(version.as_str()).or_default().push(tag.as_str());
    }
    for tags in map.values_mut() {
        tags.sort_unstable();
    }
    map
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

    #[test]
    fn info_sorts_versions_by_semver_and_caps_default_text_listing() {
        let sorted = sort_versions_semver(vec!["1.0.10", "1.0.2", "1.0.1", "1.10.0", "1.2.0"]);
        assert_eq!(sorted, vec!["1.0.1", "1.0.2", "1.0.10", "1.2.0", "1.10.0"]);

        let many: Vec<String> = (0..35).map(|i| format!("1.0.{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let sorted_many = sort_versions_semver(refs);
        let mut tags = std::collections::HashMap::new();
        tags.insert("legacy".to_string(), "1.0.0".to_string());
        tags.insert("latest".to_string(), "1.0.34".to_string());

        let (shown, omitted) = select_display_versions(&sorted_many, &tags, false);
        assert!(
            shown.contains(&"1.0.0"),
            "dist-tagged version must remain visible"
        );
        assert!(
            shown.contains(&"1.0.34"),
            "newest version must remain visible"
        );
        assert_eq!(shown.len(), 21);
        assert_eq!(omitted, 14);

        let (verbose_shown, verbose_omitted) = select_display_versions(&sorted_many, &tags, true);
        assert_eq!(verbose_shown.len(), 35);
        assert_eq!(verbose_omitted, 0);
    }
}
