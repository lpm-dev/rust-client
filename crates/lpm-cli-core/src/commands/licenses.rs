use crate::commands::manifest_metadata::graph::{
    PackageIndexes, PackageScope as LicenseScope, package_adjacency, package_scopes_from_graph,
    selected_roots,
};
use crate::commands::manifest_metadata::{
    ManifestMetadata, extract_manifest_metadata, license_expression_from_list,
    read_installed_manifest_metadata_with_graph, read_json_file,
};
use crate::install_ui;
use clap::ValueEnum;
use lpm_common::LpmError;
use lpm_lockfile::{LockedPackage, Lockfile};
use lpm_security::behavioral::manifest::license_expression_is_copyleft;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::BufWriter;
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, ValueEnum)]
pub enum LicenseFailOn {
    Copyleft,
    Missing,
}

impl LicenseFailOn {
    fn as_str(self) -> &'static str {
        match self {
            LicenseFailOn::Copyleft => "copyleft",
            LicenseFailOn::Missing => "missing",
        }
    }
}

#[derive(Debug)]
struct LicenseInventory {
    root: RootLicense,
    packages: Vec<PackageLicense>,
    denied_policy: Vec<String>,
    fail_on_policy: BTreeSet<LicenseFailOn>,
}

#[derive(Debug)]
struct RootLicense {
    name: String,
    version: String,
    licenses: Vec<String>,
    license_expression: String,
    missing: bool,
    copyleft: bool,
}

#[derive(Debug)]
struct PackageLicense {
    name: String,
    version: String,
    source: Option<String>,
    scope: &'static str,
    licenses: Vec<String>,
    license_expression: String,
    missing: bool,
    copyleft: bool,
    denied_licenses: Vec<String>,
}

#[derive(Debug)]
struct PolicySummary {
    failed: bool,
    copyleft_count: usize,
    missing_count: usize,
    denied_count: usize,
}

pub async fn run(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    fail_on: &[LicenseFailOn],
    deny: &[String],
    query: Option<&crate::commands::query::QuerySelector>,
    json_output: bool,
) -> Result<(), LpmError> {
    let selected = Lockfile::read_project_view_with_path(project_dir).map_err(|e| {
        LpmError::NotFound(format!(
            "no usable lpm.lock found. Run `lpm install` before listing licenses: {e}"
        ))
    })?;
    let mut selected_dir = selected.path.parent().unwrap_or(project_dir).to_path_buf();
    if selected.importer != "." {
        selected_dir.push(&selected.importer);
    }
    let query_match_set = match query {
        Some(selector) => {
            let evaluation = crate::commands::query::evaluate_project_query_with_inventory(
                client,
                &selected_dir,
                selector,
                crate::commands::query::QueryEvalOptions {
                    keep_omitted_rows: true,
                    populate_lpm_dependencies: false,
                    include_workspace_members: false,
                },
            )
            .await?;
            evaluation.match_set.require_decided()?;
            Some(evaluation.match_set)
        }
        None => None,
    };
    let root_json = read_json_file(&selected_dir.join("package.json"))?;
    let inventory = build_inventory(
        &selected_dir,
        root_json,
        &selected.lockfile,
        fail_on,
        deny,
        query_match_set.as_ref(),
    )?;
    let summary = policy_summary(&inventory);

    if json_output {
        emit_json(&inventory, &summary)?;
    } else {
        emit_human(&inventory, &summary)?;
    }

    if summary.failed {
        return Err(LpmError::ExitCode(1));
    }

    Ok(())
}

fn build_inventory(
    project_dir: &Path,
    root_json: Value,
    lockfile: &Lockfile,
    fail_on: &[LicenseFailOn],
    deny: &[String],
    query_filter: Option<&crate::commands::query::QueryMatchSet>,
) -> Result<LicenseInventory, LpmError> {
    let root_metadata = extract_manifest_metadata(&root_json);
    let root = RootLicense {
        name: root_project_name(&root_json, project_dir),
        version: root_json
            .get("version")
            .and_then(Value::as_str)
            .filter(|version| !version.is_empty())
            .unwrap_or("0.0.0")
            .to_string(),
        licenses: root_metadata.licenses.clone(),
        license_expression: license_expression(&root_metadata),
        missing: license_is_missing(&root_metadata.licenses),
        copyleft: licenses_are_copyleft(&root_metadata.licenses),
    };

    let denied_policy = normalize_policy_values(deny);
    let fail_on_policy = fail_on.iter().copied().collect::<BTreeSet<_>>();
    if query_filter.is_some_and(|set| set.matched.is_empty()) {
        return Ok(LicenseInventory {
            root,
            packages: Vec::new(),
            denied_policy,
            fail_on_policy,
        });
    }

    let indexes = PackageIndexes::new(&lockfile.packages);
    let roots = selected_roots(&root_json, lockfile, &indexes);
    let adjacency = package_adjacency(&lockfile.packages, &indexes);
    let local_metadata = match query_filter {
        Some(match_set) => {
            let include = |package: &LockedPackage| match_set.matches_locked_package(package);
            crate::commands::manifest_metadata::read_installed_manifest_metadata_with_graph_filtered(
                project_dir,
                lockfile,
                &indexes,
                &roots,
                &adjacency,
                Some(&include),
            )?
        }
        None => read_installed_manifest_metadata_with_graph(
            project_dir,
            lockfile,
            &indexes,
            &roots,
            &adjacency,
        )?,
    };
    let scopes = package_scopes_from_graph(lockfile, &roots, &adjacency);
    let denied_lookup: BTreeSet<String> = denied_policy
        .iter()
        .map(|value| normalize_license(value))
        .collect();

    let mut packages = Vec::with_capacity(query_filter.map_or(lockfile.packages.len(), |set| {
        set.matched.len().min(lockfile.packages.len())
    }));
    for (index, package) in lockfile.packages.iter().enumerate() {
        if local_metadata.is_platform_skipped(package) {
            continue;
        }
        if query_filter.is_some_and(|set| !set.matches_locked_package(package)) {
            continue;
        }
        packages.push(package_license(
            package,
            local_metadata.get(package),
            scopes
                .get(index)
                .copied()
                .flatten()
                .unwrap_or({
                    if package.optional {
                        LicenseScope::Optional
                    } else {
                        LicenseScope::Excluded
                    }
                })
                .as_str(),
            &denied_lookup,
        ));
    }
    packages.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then(left.version.cmp(&right.version))
            .then(left.source.cmp(&right.source))
    });

    Ok(LicenseInventory {
        root,
        packages,
        denied_policy,
        fail_on_policy,
    })
}

fn root_project_name(root_json: &Value, project_dir: &Path) -> String {
    if let Some(name) = root_json
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
    {
        return name.to_string();
    }

    project_dir
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| "project".to_string(), str::to_string)
}

fn package_license(
    package: &LockedPackage,
    metadata: Option<&ManifestMetadata>,
    scope: &'static str,
    denied_lookup: &BTreeSet<String>,
) -> PackageLicense {
    let licenses = metadata
        .map(|metadata| metadata.licenses.clone())
        .unwrap_or_default();
    let denied_licenses = licenses
        .iter()
        .filter(|license| denied_lookup.contains(&normalize_license(license)))
        .cloned()
        .collect::<Vec<_>>();
    PackageLicense {
        name: package.name.clone(),
        version: package.version.clone(),
        source: package.source.clone(),
        scope,
        license_expression: license_expression_from_list(&licenses),
        missing: license_is_missing(&licenses),
        copyleft: licenses_are_copyleft(&licenses),
        licenses,
        denied_licenses,
    }
}

fn policy_summary(inventory: &LicenseInventory) -> PolicySummary {
    let copyleft_count = inventory
        .packages
        .iter()
        .filter(|package| package.copyleft)
        .count();
    let missing_count = inventory
        .packages
        .iter()
        .filter(|package| package.missing)
        .count();
    let denied_count = inventory
        .packages
        .iter()
        .filter(|package| !package.denied_licenses.is_empty())
        .count();
    let failed = denied_count > 0
        || (copyleft_count > 0 && inventory.fail_on_policy.contains(&LicenseFailOn::Copyleft))
        || (missing_count > 0 && inventory.fail_on_policy.contains(&LicenseFailOn::Missing));

    PolicySummary {
        failed,
        copyleft_count,
        missing_count,
        denied_count,
    }
}

#[derive(Serialize)]
struct LicensesJsonOutput<'a> {
    success: bool,
    root: LicensesRootJson<'a>,
    packages: LicensesPackagesJson<'a>,
    count: usize,
    summary: LicensesSummaryJson,
    policy: LicensesPolicyJson<'a>,
}

struct LicensesPackagesJson<'a>(&'a [PackageLicense]);

impl Serialize for LicensesPackagesJson<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for package in self.0 {
            seq.serialize_element(&LicensesPackageJson {
                name: &package.name,
                version: &package.version,
                source: package
                    .source
                    .as_deref()
                    .map(super::sbom::sanitize_sbom_source),
                scope: package.scope,
                licenses: &package.licenses,
                license_expression: &package.license_expression,
                missing: package.missing,
                copyleft: package.copyleft,
                denied: !package.denied_licenses.is_empty(),
                denied_licenses: &package.denied_licenses,
            })?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct LicensesRootJson<'a> {
    name: &'a str,
    version: &'a str,
    licenses: &'a [String],
    license_expression: &'a str,
    missing: bool,
    copyleft: bool,
}

#[derive(Serialize)]
struct LicensesPackageJson<'a> {
    name: &'a str,
    version: &'a str,
    source: Option<std::borrow::Cow<'a, str>>,
    scope: &'static str,
    licenses: &'a [String],
    license_expression: &'a str,
    missing: bool,
    copyleft: bool,
    denied: bool,
    denied_licenses: &'a [String],
}

#[derive(Serialize)]
struct LicensesSummaryJson {
    copyleft: usize,
    missing: usize,
    denied: usize,
}

#[derive(Serialize)]
struct LicensesPolicyJson<'a> {
    fail_on: Vec<&'static str>,
    deny: &'a [String],
    failed: bool,
}

fn write_json(
    mut writer: impl std::io::Write,
    inventory: &LicenseInventory,
    summary: &PolicySummary,
) -> Result<(), LpmError> {
    let payload = LicensesJsonOutput {
        count: inventory.packages.len(),
        packages: LicensesPackagesJson(&inventory.packages),
        policy: LicensesPolicyJson {
            deny: &inventory.denied_policy,
            fail_on: inventory
                .fail_on_policy
                .iter()
                .map(|policy| policy.as_str())
                .collect(),
            failed: summary.failed,
        },
        root: LicensesRootJson {
            copyleft: inventory.root.copyleft,
            license_expression: &inventory.root.license_expression,
            licenses: &inventory.root.licenses,
            missing: inventory.root.missing,
            name: &inventory.root.name,
            version: &inventory.root.version,
        },
        success: !summary.failed,
        summary: LicensesSummaryJson {
            copyleft: summary.copyleft_count,
            denied: summary.denied_count,
            missing: summary.missing_count,
        },
    };
    serde_json::to_writer_pretty(&mut writer, &payload).map_err(|error| {
        if error.is_io() {
            let error = std::io::Error::from(error);
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!("failed to serialize licenses JSON: {error}"),
            ))
        } else {
            LpmError::Json(error)
        }
    })?;
    writer.write_all(b"\n").map_err(LpmError::Io)?;
    writer.flush().map_err(LpmError::Io)
}

fn emit_json(inventory: &LicenseInventory, summary: &PolicySummary) -> Result<(), LpmError> {
    let stdout = std::io::stdout();
    match write_json(
        BufWriter::with_capacity(64 * 1024, stdout.lock()),
        inventory,
        summary,
    ) {
        Ok(()) => Ok(()),
        Err(LpmError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            if summary.failed {
                Ok(())
            } else {
                Err(LpmError::StdoutBrokenPipe)
            }
        }
        Err(error) => Err(error),
    }
}

fn emit_human(inventory: &LicenseInventory, summary: &PolicySummary) -> Result<(), LpmError> {
    let mut table = install_ui::Table::new().indent(0);
    table.header(&["Package", "Version", "Scope", "License"]);
    for package in &inventory.packages {
        table.row([
            install_ui::field(&package.name),
            install_ui::field(&package.version),
            install_ui::dim(package.scope),
            license_cell(package),
        ]);
    }
    table
        .try_print_stdout_ignoring_broken_pipe()
        .map_err(LpmError::Io)?;

    if summary.failed {
        install_ui::warn_untrusted(&format!(
            "license policy failed: {} copyleft, {} missing, {} denied",
            summary.copyleft_count, summary.missing_count, summary.denied_count
        ));
    } else {
        install_ui::done_untrusted(&format!(
            "Listed {} package license(s)",
            inventory.packages.len()
        ));
    }
    Ok(())
}

fn normalize_policy_values(values: &[String]) -> Vec<String> {
    let mut normalized = values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    normalized.sort_by_key(|value| normalize_license(value));
    normalized.dedup_by(|left, right| normalize_license(left) == normalize_license(right));
    normalized
}

fn license_expression(metadata: &ManifestMetadata) -> String {
    license_expression_from_list(&metadata.licenses)
}

fn licenses_are_copyleft(licenses: &[String]) -> bool {
    licenses
        .iter()
        .any(|license| license_expression_is_copyleft(license))
}

fn license_is_missing(licenses: &[String]) -> bool {
    licenses.is_empty()
        || licenses
            .iter()
            .all(|license| is_no_license_marker(license.as_str()))
}

fn is_no_license_marker(license: &str) -> bool {
    let normalized = normalize_license(license);
    normalized == "noassertion"
        || normalized == "unlicensed"
        || normalized == "none"
        || normalized == "proprietary"
        || normalized.starts_with("see license in")
}

fn normalize_license(license: &str) -> String {
    license.trim().to_ascii_lowercase()
}

/// A license in red when it's missing or denied, and in yellow when it's
/// copyleft, so the rows a policy cares about stand out.
fn license_cell(package: &PackageLicense) -> install_ui::TerminalFragment {
    if package.missing || !package.denied_licenses.is_empty() {
        install_ui::red(&package.license_expression)
    } else if package.copyleft {
        install_ui::yellow(&package.license_expression)
    } else {
        install_ui::field(&package.license_expression)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_is_missing_treats_unlicensed_markers_as_missing() {
        assert!(license_is_missing(&["UNLICENSED".to_string()]));
        assert!(license_is_missing(&["SEE LICENSE IN LICENSE".to_string()]));
        assert!(!license_is_missing(&["MIT".to_string()]));
    }

    #[test]
    fn policy_summary_fails_on_denied_license_without_fail_on_flag() {
        let inventory = LicenseInventory {
            root: RootLicense {
                name: "app".to_string(),
                version: "1.0.0".to_string(),
                licenses: vec!["MIT".to_string()],
                license_expression: "MIT".to_string(),
                missing: false,
                copyleft: false,
            },
            packages: vec![PackageLicense {
                name: "dep".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                scope: "required",
                licenses: vec!["GPL-3.0".to_string()],
                license_expression: "GPL-3.0".to_string(),
                missing: false,
                copyleft: true,
                denied_licenses: vec!["GPL-3.0".to_string()],
            }],
            denied_policy: vec!["GPL-3.0".to_string()],
            fail_on_policy: BTreeSet::new(),
        };

        let summary = policy_summary(&inventory);

        assert!(summary.failed);
        assert_eq!(summary.denied_count, 1);

        let mut buf = Vec::new();
        write_json(&mut buf, &inventory, &summary).unwrap();
        let parsed: Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(parsed["success"], false);
        assert_eq!(parsed["count"], 1);
        assert_eq!(parsed["summary"]["copyleft"], 1);
        assert_eq!(parsed["summary"]["denied"], 1);
        assert_eq!(parsed["packages"][0]["denied"], true);
        assert_eq!(parsed["packages"][0]["name"], "dep");
    }

    #[test]
    fn licenses_json_sanitizes_credentials_and_query_from_package_source() {
        let inventory = LicenseInventory {
            root: RootLicense {
                name: "app".to_string(),
                version: "1.0.0".to_string(),
                licenses: vec!["MIT".to_string()],
                license_expression: "MIT".to_string(),
                missing: false,
                copyleft: false,
            },
            packages: vec![PackageLicense {
                name: "private-tarball".to_string(),
                version: "1.0.0".to_string(),
                source: Some(
                    "tarball+https://user:secret@cdn.example/pkg.tgz?sig=secret-token#frag"
                        .to_string(),
                ),
                scope: "required",
                licenses: vec!["MIT".to_string()],
                license_expression: "MIT".to_string(),
                missing: false,
                copyleft: false,
                denied_licenses: Vec::new(),
            }],
            denied_policy: Vec::new(),
            fail_on_policy: BTreeSet::new(),
        };
        let summary = policy_summary(&inventory);
        let mut buf = Vec::new();
        write_json(&mut buf, &inventory, &summary).unwrap();
        let parsed: Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(
            parsed["packages"][0]["source"],
            "tarball+https://cdn.example/pkg.tgz"
        );
    }
}
