//! `lpm global` — commands against the global manifest.
//!
//! Subcommands: `list` (with `--outdated`/`--verbose`), `bin`,
//! `path <pkg>`, `link [path]`, `unlink <pkg>`, `remove <pkg>`
//! (= `lpm uninstall -g <pkg>`), `update [<pkg>[@<spec>]]` (with `--dry-run`).
//! Read-only commands (`list`, `bin`, `path`) do not acquire a lock.

use crate::install_ui;
use futures::StreamExt;
use lpm_common::color::Painted;
use lpm_common::{LpmError, LpmRoot, format_bytes, sanitize_for_terminal, with_exclusive_lock};
use lpm_global::{GlobalManifest, PackageEntry, PackageSource, find_command_collisions};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

mod local_transaction;
mod rebuild;
pub(crate) use local_transaction::{pending as local_link_pending, recover as recover_local_links};

const LOCAL_LINK_SPEC_PREFIX: &str = "link:";
const GLOBAL_OUTDATED_METADATA_CONCURRENCY: usize = 4;

/// Subcommands for managing globally installed packages (`lpm global`).
#[derive(Debug, clap::Subcommand)]
pub enum GlobalCmd {
    /// List globally-installed packages with their active versions and exposed commands.
    List {
        /// Compare each install's resolved version against the registry
        /// and flag packages with a newer matching or latest release.
        #[arg(long)]
        outdated: bool,

        /// Show install date, on-disk size, and root path per package.
        #[arg(long)]
        verbose: bool,
    },

    /// Print the directory `~/.lpm/bin/` (the dir where global-install
    /// shims live; what users add to their PATH).
    Bin,

    /// Print the install root for one specific globally-installed package.
    Path {
        /// Package name (e.g. `eslint`, `@lpm.dev/owner.tool`).
        package: String,
    },

    /// Link a local package's bin entries into the global PATH surface.
    Link {
        /// Local package directory. Defaults to the current directory.
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,
    },

    /// Remove a local package link created with `lpm global link`.
    Unlink {
        /// Package name (e.g. `my-cli`, `@scope/tool`).
        package: String,
    },

    /// Remove a globally-installed package.
    ///
    /// Equivalent to `lpm uninstall -g <pkg>`. Removes the package's exposed
    /// shims, aliases, and global installation directory.
    Remove {
        /// Package name (e.g. `eslint`, `@lpm.dev/owner.tool`).
        package: String,
    },

    /// Update a globally-installed package (or all of them).
    ///
    /// With no argument: re-resolve every globally-installed package against
    /// its recorded version constraint and upgrade any that have a newer
    /// matching version available, preserving configured ranges and dist-tags.
    ///
    /// With `<pkg>` (no version): re-resolve and upgrade that package against
    /// its recorded version constraint.
    ///
    /// With `<pkg>@<spec>`: update the package's recorded version constraint
    /// using the same rules as `lpm install <pkg>@<spec>`, then upgrade to the
    /// matching release.
    ///
    /// Use `--dry-run` to print the upgrade plan without changing installations.
    Update {
        /// Optional package spec. Omit to update every globally-installed
        /// package; pass `<pkg>` to update one, or `<pkg>@<spec>` to change
        /// its version constraint and upgrade.
        package: Option<String>,

        /// Print the upgrade plan without doing the work.
        #[arg(long)]
        dry_run: bool,
    },
    /// Rebuild a globally-installed package to run approved lifecycle scripts.
    ///
    /// Re-runs approved lifecycle scripts for the installed version using its
    /// existing lockfile while preserving global approvals, command aliases,
    /// installed version, and recorded version constraint.
    Rebuild {
        /// Globally-installed package name (e.g. `esbuild`, `@anthropic-ai/claude-code`).
        package: String,

        /// Run lifecycle scripts with strict sandbox containment.
        #[arg(long, conflicts_with = "no_sandbox")]
        strict_sandbox: bool,

        /// Disable lifecycle script sandboxing for this rebuild.
        #[arg(long, conflicts_with = "strict_sandbox")]
        no_sandbox: bool,

        /// Replace an existing global command owned by another package.
        #[arg(long = "replace-bin", value_name = "CMD")]
        replace_bin: Vec<String>,

        /// Expose a declared binary under an alternate global command name (`<orig>=<alias>`).
        #[arg(long = "alias", value_name = "ORIG=ALIAS")]
        alias: Vec<String>,
    },
}

pub async fn run(
    client: &lpm_registry::RegistryClient,
    action: GlobalCmd,
    json_output: bool,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;

    match action {
        GlobalCmd::List {
            outdated: true,
            verbose,
        } => {
            let manifest = lpm_global::read_for(&root)?;
            run_list_outdated(client, &root, &manifest, verbose, json_output).await
        }
        GlobalCmd::List { outdated, verbose } => {
            let manifest = lpm_global::read_for(&root)?;
            run_list(&root, &manifest, outdated, verbose, json_output);
            Ok(())
        }
        GlobalCmd::Bin => {
            run_bin(&root, json_output);
            Ok(())
        }
        GlobalCmd::Path { package } => {
            let manifest = lpm_global::read_for(&root)?;
            run_path(&root, &manifest, &package, json_output)
        }
        GlobalCmd::Link { path } => run_link(&root, path.as_deref(), json_output),
        GlobalCmd::Unlink { package } => run_unlink(&root, &package, json_output),
        GlobalCmd::Remove { package } => {
            crate::commands::uninstall_global::run(&package, json_output).await
        }
        GlobalCmd::Update { package, dry_run } => {
            crate::commands::update_global::run(client, package.as_deref(), dry_run, json_output)
                .await
        }
        GlobalCmd::Rebuild {
            package,
            strict_sandbox,
            no_sandbox,
            replace_bin,
            alias,
        } => {
            let resolution =
                crate::commands::install_global::CollisionResolution::parse_from_flags(
                    &replace_bin,
                    &alias,
                )
                .map_err(LpmError::Global)?;
            rebuild::run(
                client,
                &package,
                strict_sandbox,
                no_sandbox,
                resolution,
                json_output,
            )
            .await
        }
    }
}

// ─── list ──────────────────────────────────────────────────────────────

fn run_list(
    root: &LpmRoot,
    manifest: &GlobalManifest,
    _outdated: bool,
    verbose: bool,
    json_output: bool,
) {
    let alias_commands = index_alias_commands(manifest);
    // `outdated == true` is routed through `run_list_outdated` in the
    // dispatch match — this function only sees the non-outdated path.
    if json_output {
        emit_list_json(root, manifest, &alias_commands, verbose);
    } else {
        emit_list_human(root, manifest, &alias_commands, verbose);
    }
}

// ─── lpm global list --outdated ─────────────────────────────────

/// compare each globally-installed package's resolved
/// version against the highest version the registry exposes under the
/// package's persisted `saved_spec`. Report packages whose registry
/// has something newer.
/// Schema: each outdated row carries (current, latest) versions + the
/// saved_spec used for comparison. The caller can pipe `--json` output
/// into a script that auto-runs `lpm global update <pkg>` for each
/// outdated row.
async fn run_list_outdated(
    client: &lpm_registry::RegistryClient,
    root: &LpmRoot,
    manifest: &GlobalManifest,
    verbose: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if manifest.packages.is_empty() {
        // No globally-installed packages → nothing to check. Matches
        // the shape of `run_list` on an empty manifest but uses a
        // clearer "nothing to compare" message in human mode.
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "success": true,
                    "outdated": [],
                    "up_to_date": [],
                    "unresolved": [],
                    "count_outdated": 0,
                    "count_unresolved": 0,
                }))
                .unwrap()
            );
        } else {
            install_ui::warn("No globally-installed packages");
        }
        return Ok(());
    }

    let package_count = manifest.packages.len();
    let mut local_links = Vec::with_capacity(package_count);
    let mut lpm_names = Vec::with_capacity(package_count);
    let mut npm_names = Vec::with_capacity(package_count);
    for (name, entry) in &manifest.packages {
        match entry.source {
            PackageSource::LocalLink => local_links.push(name.clone()),
            _ if lpm_common::package_name::is_lpm_package(name) => {
                lpm_names.push(name.clone());
            }
            _ => npm_names.push(name.clone()),
        }
    }

    if lpm_names.is_empty() && npm_names.is_empty() {
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "success": true,
                    "outdated": [],
                    "up_to_date": [],
                    "unresolved": [],
                    "skipped_local_links": local_links,
                    "count_outdated": 0,
                    "count_unresolved": 0,
                }))
                .unwrap()
            );
        } else {
            install_ui::done_untrusted(&format!(
                "No registry-backed global packages to check ({} local link{} skipped).",
                local_links.len(),
                if local_links.len() == 1 { "" } else { "s" },
            ));
        }
        return Ok(());
    }

    let route_table = lpm_registry::RouteTable::from_env_and_filesystem_with_lpm_registry(
        &root.global_root(),
        Some(client.base_url()),
    )?;
    let reads = crate::commands::registry_reads::RegistryReads {
        lpm: !lpm_names.is_empty(),
        npm: npm_names.iter().any(|name| {
            matches!(
                super::global_util::metadata_route(&route_table, name),
                lpm_registry::UpstreamRoute::NpmDirect
            )
        }),
    };
    let read_context = crate::commands::registry_reads::configure_registry_read_context(
        client,
        route_table,
        reads,
    )?;
    if !json_output {
        read_context.announce();
    }
    let crate::commands::registry_reads::RoutedReadContext {
        client,
        route_table: routes,
    } = read_context;
    let client = &client;
    let mut outdated: Vec<OutdatedRow> = Vec::new();
    let mut up_to_date: Vec<String> = Vec::new();
    let mut unresolved: Vec<UnresolvedRow> = Vec::new();
    let alias_commands = index_alias_commands(manifest);
    let release_age_policy = crate::release_age_selection::resolver_policy_for_project(
        &root.global_root(),
        None,
        false,
        json_output,
    )?;

    if !lpm_names.is_empty() {
        let mut pending_names: HashSet<String> = lpm_names.iter().cloned().collect();
        let stream = client.batch_metadata_stream(&lpm_names).await?;
        let metadata_stream = futures::stream::unfold(Some(stream), |state| async move {
            let mut stream = state?;
            match stream.next().await {
                Ok(Some(entry)) => Some((Ok(entry), Some(stream))),
                Ok(None) => None,
                Err(error) => Some((Err(error), None)),
            }
        });
        let release_age_policy_ref = &release_age_policy;
        let hydrated_metadata = metadata_stream
            .map(|metadata_result| async move {
                let (name, mut metadata) = metadata_result?;
                let hydration_result =
                    crate::release_age_selection::hydrate_release_times_if_needed(
                        client,
                        &mut metadata,
                        release_age_policy_ref,
                        crate::release_age_selection::ReleaseTimeMetadataSource::WorkerOnly,
                    )
                    .await
                    .map(|()| metadata);
                Ok::<_, LpmError>((name, hydration_result))
            })
            .buffer_unordered(GLOBAL_OUTDATED_METADATA_CONCURRENCY);
        futures::pin_mut!(hydrated_metadata);
        while let Some(result) = hydrated_metadata.next().await {
            let (name, metadata_result) = result?;
            pending_names.remove(&name);
            let Some(entry) = manifest.packages.get(&name) else {
                continue;
            };
            let metadata = match metadata_result {
                Ok(metadata) => metadata,
                Err(error) => {
                    unresolved.push(UnresolvedRow {
                        package: name,
                        reason: error.to_string(),
                    });
                    continue;
                }
            };
            classify_global_outdated_entry(
                &name,
                entry,
                &metadata,
                &alias_commands,
                &release_age_policy,
                &mut outdated,
                &mut up_to_date,
                &mut unresolved,
            );
        }
        unresolved.extend(pending_names.into_iter().map(|package| UnresolvedRow {
            package,
            reason: "no registry metadata returned for this package".to_string(),
        }));
    }

    let routes = &routes;
    let release_age_policy_ref = &release_age_policy;
    let npm_fetches = futures::stream::iter(npm_names.into_iter().map(|name| async move {
        let result = async {
            let route = super::global_util::metadata_route(routes, &name);
            let mut metadata = client.get_npm_metadata_routed(&name, route.clone()).await?;
            crate::release_age_selection::hydrate_release_times_if_needed(
                client,
                &mut metadata,
                release_age_policy_ref,
                crate::release_age_selection::ReleaseTimeMetadataSource::Routed(&route),
            )
            .await?;
            Ok::<_, LpmError>(metadata)
        }
        .await;
        (name, result)
    }))
    .buffer_unordered(GLOBAL_OUTDATED_METADATA_CONCURRENCY);
    futures::pin_mut!(npm_fetches);
    while let Some((name, metadata_result)) = npm_fetches.next().await {
        let metadata = match metadata_result {
            Ok(metadata) => metadata,
            Err(error) => {
                unresolved.push(UnresolvedRow {
                    package: name,
                    reason: error.to_string(),
                });
                continue;
            }
        };
        let entry = manifest
            .packages
            .get(&name)
            .expect("npm name came from the global manifest");
        classify_global_outdated_entry(
            &name,
            entry,
            &metadata,
            &alias_commands,
            &release_age_policy,
            &mut outdated,
            &mut up_to_date,
            &mut unresolved,
        );
    }
    outdated.sort_by(|a, b| a.package.cmp(&b.package));
    up_to_date.sort();
    unresolved.sort_by(|a, b| a.package.cmp(&b.package));

    if json_output {
        emit_outdated_json(&outdated, &up_to_date, &unresolved, &local_links);
    } else {
        emit_outdated_human(&outdated, &up_to_date, &unresolved, &local_links, verbose);
    }
    if !unresolved.is_empty() {
        return Err(LpmError::ExitCode(1));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn classify_global_outdated_entry(
    name: &str,
    entry: &PackageEntry,
    metadata: &lpm_registry::PackageMetadata,
    alias_commands: &AliasCommandIndex<'_>,
    release_age_policy: &lpm_resolver::ResolverPolicy,
    outdated: &mut Vec<OutdatedRow>,
    up_to_date: &mut Vec<String>,
    unresolved: &mut Vec<UnresolvedRow>,
) {
    let allowed_versions =
        match crate::release_age_selection::allowed_version_index(metadata, release_age_policy) {
            Ok(index) => index,
            Err(error) => {
                unresolved.push(UnresolvedRow {
                    package: name.to_string(),
                    reason: error.to_string(),
                });
                return;
            }
        };
    let wanted = match pick_latest_matching_from_index(
        metadata,
        &entry.saved_spec,
        release_age_policy,
        &allowed_versions,
    ) {
        Ok(version) => version,
        Err(reason) => {
            unresolved.push(UnresolvedRow {
                package: name.to_string(),
                reason,
            });
            return;
        }
    };
    let current = match lpm_semver::Version::parse(&entry.resolved) {
        Ok(version) => version,
        Err(error) => {
            unresolved.push(UnresolvedRow {
                package: name.to_string(),
                reason: format!(
                    "installed version {:?} is not valid semver: {error}",
                    entry.resolved
                ),
            });
            return;
        }
    };
    let candidate = match lpm_semver::Version::parse(&wanted) {
        Ok(version) => version,
        Err(error) => {
            unresolved.push(UnresolvedRow {
                package: name.to_string(),
                reason: format!("registry selected an invalid version {wanted:?}: {error}"),
            });
            return;
        }
    };
    let latest = allowed_versions.latest;
    let newer_latest = lpm_semver::Version::parse(&latest).is_ok_and(|version| version > current);
    if candidate <= current && !newer_latest {
        up_to_date.push(name.to_string());
        return;
    }
    outdated.push(OutdatedRow {
        package: name.to_string(),
        current: entry.resolved.clone(),
        wanted,
        latest,
        saved_spec: entry.saved_spec.clone(),
        bins: enrich_commands(name, entry, alias_commands),
    });
}

/// One row in the `--outdated` report where the registry has a newer
/// version that satisfies the persisted `saved_spec`.
#[derive(Debug, Clone)]
struct OutdatedRow {
    package: String,
    current: String,
    wanted: String,
    latest: String,
    saved_spec: String,
    bins: Vec<String>,
}

/// A globally-installed package that could not be compared — missing
/// from the batch response, or `saved_spec` had no matching version.
#[derive(Debug, Clone)]
struct UnresolvedRow {
    package: String,
    reason: String,
}

/// Pick the highest registry version that satisfies `saved_spec`.
/// Same resolver-precedence as `update_global::pick_version` but
/// inlined here to keep `lpm global list --outdated` independent of `update_global` internals.
fn pick_latest_matching_from_index(
    meta: &lpm_registry::PackageMetadata,
    saved_spec: &str,
    policy: &lpm_resolver::ResolverPolicy,
    allowed_versions: &crate::release_age_selection::AllowedVersionIndex,
) -> Result<String, String> {
    // Dist-tag fast path: `latest`, `next`, etc. can appear in
    // saved_spec directly (e.g. bulk-install default). Mirrors
    // update_global.
    if meta.dist_tags.contains_key(saved_spec) {
        return allowed_versions
            .resolve_spec(meta, saved_spec, policy)
            .map_err(|error| error.to_string());
    }
    // Exact pins that disappeared upstream should surface as unresolved,
    // not silently report up-to-date.
    if lpm_semver::Version::parse(saved_spec).is_ok() {
        if meta.versions.contains_key(saved_spec) {
            return allowed_versions
                .resolve_spec(meta, saved_spec, policy)
                .map_err(|error| error.to_string());
        }
        return Err(format!(
            "registry no longer serves the exact-pinned version '{saved_spec}' for '{}' — \
             the version may have been yanked or deleted upstream",
            meta.name
        ));
    }
    // Wildcard: highest version allowed by the active release-age policy.
    if saved_spec == "*" {
        return Ok(allowed_versions.latest.clone());
    }
    // Range: max-satisfying.
    lpm_semver::VersionReq::parse(saved_spec)
        .map_err(|e| format!("saved_spec {saved_spec:?} is not a valid range: {e}"))?;
    allowed_versions
        .resolve_spec(meta, saved_spec, policy)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
fn pick_latest_matching(
    meta: &lpm_registry::PackageMetadata,
    saved_spec: &str,
    policy: &lpm_resolver::ResolverPolicy,
) -> Result<String, String> {
    let allowed_versions = crate::release_age_selection::allowed_version_index(meta, policy)
        .map_err(|error| error.to_string())?;
    pick_latest_matching_from_index(meta, saved_spec, policy, &allowed_versions)
}

fn emit_outdated_json(
    outdated: &[OutdatedRow],
    up_to_date: &[String],
    unresolved: &[UnresolvedRow],
    local_links: &[String],
) {
    let out_entries: Vec<_> = outdated
        .iter()
        .map(|r| {
            serde_json::json!({
                "package": r.package,
                "current": r.current,
                "wanted": r.wanted,
                "latest": r.latest,
                "saved_spec": r.saved_spec,
            })
        })
        .collect();
    let unresolved_entries: Vec<_> = unresolved
        .iter()
        .map(|r| serde_json::json!({"package": r.package, "reason": r.reason}))
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "success": unresolved.is_empty(),
            "count_outdated": outdated.len(),
            "count_unresolved": unresolved.len(),
            "outdated": out_entries,
            "up_to_date": up_to_date,
            "unresolved": unresolved_entries,
            "skipped_local_links": local_links,
        }))
        .unwrap()
    );
}

fn emit_outdated_human(
    outdated: &[OutdatedRow],
    up_to_date: &[String],
    unresolved: &[UnresolvedRow],
    local_links: &[String],
    verbose: bool,
) {
    if outdated.is_empty() && unresolved.is_empty() {
        install_ui::done_untrusted(&format!(
            "All {} registry-backed global package{} are up-to-date.",
            up_to_date.len(),
            if up_to_date.len() == 1 { "" } else { "s" },
        ));
        if !local_links.is_empty() && verbose {
            let names_safe: Vec<String> = local_links
                .iter()
                .map(|n| sanitize_for_terminal(n))
                .collect();
            install_ui::phase_line(crate::install_ui::terminal_line!(
                "{} local link{} skipped: {}",
                local_links.len(),
                if local_links.len() == 1 { "" } else { "s" },
                install_ui::dim(&names_safe.join(", ")),
            ));
        }
        return;
    }

    if !outdated.is_empty() {
        println!();
        let widths = OutdatedTableWidths::for_rows(outdated);
        println!(
            "{}  {}  {}  {}  {}",
            format!("{:<width$}", "Package", width = widths.package).dimmed(),
            format!("{:<width$}", "Current", width = widths.current).dimmed(),
            format!("{:<width$}", "Wanted", width = widths.wanted).dimmed(),
            format!("{:<width$}", "Latest", width = widths.latest).dimmed(),
            "Bins".dimmed()
        );
        for r in outdated {
            let package_safe = sanitize_for_terminal(&r.package);
            let current_safe = sanitize_for_terminal(&r.current);
            let wanted_safe = sanitize_for_terminal(&r.wanted);
            let latest_safe = sanitize_for_terminal(&r.latest);
            let bins_safe = format_bins(&r.bins);
            let package_col = format!("{package_safe:<width$}", width = widths.package);
            let current_col = format!("{current_safe:<width$}", width = widths.current).dimmed();
            let wanted_col = format!("{wanted_safe:<width$}", width = widths.wanted).green();
            let latest_raw = format!("{latest_safe:<width$}", width = widths.latest);
            let latest_col = style_latest_version(&latest_raw, &r.wanted, &r.latest);
            let spec_suffix = if verbose {
                let spec_safe = sanitize_for_terminal(&r.saved_spec);
                format!("  (spec: {})", spec_safe.dimmed())
            } else {
                String::new()
            };
            println!(
                "{}  {}  {}  {}  {}{}",
                package_col,
                current_col,
                wanted_col,
                latest_col,
                bins_safe.dimmed(),
                spec_suffix,
            );
        }
        println!();
    }
    if !unresolved.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{} package{} could not be compared:",
            unresolved.len(),
            if unresolved.len() == 1 { "" } else { "s" },
        ));
        for r in unresolved {
            let package_safe = sanitize_for_terminal(&r.package);
            let reason_safe = sanitize_for_terminal(&r.reason);
            println!("    {}: {}", package_safe.bold(), reason_safe.dimmed());
        }
        println!();
    }
    if !up_to_date.is_empty() && verbose {
        let names_safe: Vec<String> = up_to_date
            .iter()
            .map(|n| sanitize_for_terminal(n))
            .collect();
        install_ui::phase_line(crate::install_ui::terminal_line!(
            "{} up-to-date: {}",
            up_to_date.len(),
            install_ui::dim(&names_safe.join(", ")),
        ));
    }
    if unresolved.is_empty() {
        let checked_count = outdated.len() + up_to_date.len();
        install_ui::done_untrusted(&format!(
            "{} global package{} installed",
            checked_count,
            if checked_count == 1 { "" } else { "s" },
        ));
    }
}

struct OutdatedTableWidths {
    package: usize,
    current: usize,
    wanted: usize,
    latest: usize,
}

impl OutdatedTableWidths {
    fn for_rows(rows: &[OutdatedRow]) -> Self {
        let mut widths = Self {
            package: "Package".len(),
            current: "Current".len(),
            wanted: "Wanted".len(),
            latest: "Latest".len(),
        };
        for row in rows {
            widths.package = widths
                .package
                .max(sanitize_for_terminal(&row.package).len());
            widths.current = widths
                .current
                .max(sanitize_for_terminal(&row.current).len());
            widths.wanted = widths.wanted.max(sanitize_for_terminal(&row.wanted).len());
            widths.latest = widths.latest.max(sanitize_for_terminal(&row.latest).len());
        }
        widths
    }
}

fn format_bins(bins: &[String]) -> String {
    if bins.is_empty() {
        return "-".to_string();
    }
    bins.iter()
        .map(|bin| sanitize_for_terminal(bin))
        .collect::<Vec<_>>()
        .join(", ")
}

fn style_latest_version(padded_latest: &str, wanted: &str, latest: &str) -> String {
    if latest == wanted {
        return padded_latest.yellow();
    }
    let wanted_major = lpm_semver::Version::parse(wanted).ok().map(|v| v.major());
    let latest_major = lpm_semver::Version::parse(latest).ok().map(|v| v.major());
    if matches!((wanted_major, latest_major), (Some(wanted), Some(latest)) if latest > wanted) {
        padded_latest.red()
    } else {
        padded_latest.yellow()
    }
}

fn emit_list_json(
    root: &LpmRoot,
    manifest: &GlobalManifest,
    alias_commands: &AliasCommandIndex<'_>,
    verbose: bool,
) {
    let entries: Vec<_> = manifest
        .packages
        .iter()
        .map(|(name, e)| package_to_json(root, name, e, alias_commands, verbose))
        .collect();
    let body = serde_json::json!({
        "success": true,
        "count": manifest.packages.len(),
        "packages": entries,
    });
    println!("{}", serde_json::to_string_pretty(&body).unwrap());
}

fn pending_commands_for_entry(root: &LpmRoot, entry: &PackageEntry) -> Vec<String> {
    if !entry.commands.is_empty() || entry.source == PackageSource::LocalLink {
        return Vec::new();
    }
    let install_root = root.global_root().join(&entry.root);
    lpm_global::read_marker(&install_root)
        .ok()
        .flatten()
        .filter(lpm_global::InstallReadyMarker::is_pending_script_review)
        .map(|marker| marker.pending_commands)
        .unwrap_or_default()
}

fn package_to_json(
    root: &LpmRoot,
    name: &str,
    entry: &PackageEntry,
    alias_commands: &AliasCommandIndex<'_>,
    verbose: bool,
) -> serde_json::Value {
    let commands = enrich_commands(name, entry, alias_commands);
    let pending_commands = pending_commands_for_entry(root, entry);
    let mut obj = serde_json::json!({
        "name": name,
        "version": entry.resolved,
        "saved_spec": entry.saved_spec,
        "source": entry.source,
        "commands": commands,
    });
    if !pending_commands.is_empty() {
        obj["status"] = serde_json::Value::String("pending_script_review".into());
        obj["pending_commands"] = serde_json::json!(pending_commands);
    }
    if verbose {
        let install_root = root.global_root().join(&entry.root);
        let bytes = dir_size(&install_root).unwrap_or(0);
        obj["installed_at"] = serde_json::Value::String(entry.installed_at.to_rfc3339());
        obj["bytes_on_disk"] = serde_json::json!(bytes);
        obj["size_on_disk"] = serde_json::Value::String(format_bytes(bytes));
        obj["root"] = serde_json::Value::String(install_root.display().to_string());
        if let Some(path) = linked_source_path(entry) {
            obj["linked_path"] = serde_json::Value::String(path.to_string());
        }
    }
    obj
}

fn emit_list_human(
    root: &LpmRoot,
    manifest: &GlobalManifest,
    alias_commands: &AliasCommandIndex<'_>,
    verbose: bool,
) {
    if manifest.packages.is_empty() {
        install_ui::warn("No globally-installed packages");
        if !root.global_manifest().exists() {
            install_ui::phase_untrusted(&format!(
                "Run `lpm install -g <pkg>` to install one. Manifest lives at {}.",
                root.global_manifest().display()
            ));
        }
        return;
    }

    println!();
    println!(
        "  {} global package{}:",
        manifest.packages.len().to_string().bold(),
        if manifest.packages.len() == 1 {
            ""
        } else {
            "s"
        }
    );
    for (name, entry) in &manifest.packages {
        let commands = enrich_commands(name, entry, alias_commands);
        let pending_commands = pending_commands_for_entry(root, entry);
        let cmds_str = if !commands.is_empty() {
            commands
                .iter()
                .map(|c| sanitize_for_terminal(c))
                .collect::<Vec<_>>()
                .join(", ")
        } else if !pending_commands.is_empty() {
            let pending_list = pending_commands
                .iter()
                .map(|c| sanitize_for_terminal(c))
                .collect::<Vec<_>>()
                .join(", ");
            format!("(pending script review: {pending_list})")
                .yellow()
                .to_string()
        } else {
            "(no commands)".dimmed().to_string()
        };
        let name_safe = sanitize_for_terminal(name);
        let resolved_safe = sanitize_for_terminal(&entry.resolved);
        println!(
            "    {} {} \u{2014} {}",
            name_safe.bold(),
            format!("@{resolved_safe}").dimmed(),
            cmds_str
        );
        if verbose {
            let install_root = root.global_root().join(&entry.root);
            let bytes = dir_size(&install_root).unwrap_or(0);
            let spec_safe = sanitize_for_terminal(&entry.saved_spec);
            println!(
                "        spec: {}    installed: {}    size: {}",
                spec_safe.dimmed(),
                entry.installed_at.date().to_string().dimmed(),
                format_bytes(bytes).dimmed()
            );
            let root_safe = sanitize_for_terminal(&install_root.display().to_string());
            println!("        root: {}", root_safe.dimmed());
            if let Some(path) = linked_source_path(entry) {
                let path_safe = sanitize_for_terminal(path);
                println!("        linked: {}", path_safe.dimmed());
            }
        }
    }
    if !manifest.aliases.is_empty() {
        println!();
        println!(
            "  {} alias{}:",
            manifest.aliases.len().to_string().bold(),
            if manifest.aliases.len() == 1 {
                ""
            } else {
                "es"
            }
        );
        for (alias, entry) in &manifest.aliases {
            let alias_safe = sanitize_for_terminal(alias);
            let package_safe = sanitize_for_terminal(&entry.package);
            let bin_safe = sanitize_for_terminal(&entry.bin);
            println!(
                "    {} \u{2192} {}'s {}",
                alias_safe.bold(),
                package_safe,
                bin_safe.dimmed()
            );
        }
    }
    println!();
    install_ui::done_untrusted(&format!(
        "{} global package{} installed",
        manifest.packages.len(),
        if manifest.packages.len() == 1 {
            ""
        } else {
            "s"
        }
    ));
}

/// Annotate command list with `(alias of X)` when an alias maps onto
/// a package's declared bin from another package. Per the plan: a
/// package's row keeps its declared commands; aliases live in the
/// `[aliases]` table with their owning bin.
type AliasCommandIndex<'a> = HashMap<&'a str, Vec<String>>;

fn index_alias_commands(manifest: &GlobalManifest) -> AliasCommandIndex<'_> {
    let mut index = HashMap::with_capacity(manifest.aliases.len());
    for (alias_name, alias_entry) in &manifest.aliases {
        index
            .entry(alias_entry.package.as_str())
            .or_insert_with(Vec::new)
            .push(format!("{alias_name} (alias of {})", alias_entry.bin));
    }
    index
}

fn enrich_commands(
    pkg_name: &str,
    entry: &PackageEntry,
    alias_commands: &AliasCommandIndex<'_>,
) -> Vec<String> {
    let mut out: Vec<String> = entry.commands.clone();
    if let Some(aliases) = alias_commands.get(pkg_name) {
        out.reserve(aliases.len());
        out.extend(aliases.iter().cloned());
    }
    out
}

// ─── bin ───────────────────────────────────────────────────────────────

fn run_bin(root: &LpmRoot, json_output: bool) {
    let path = root.bin_dir();
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "path": path.display().to_string(),
            }))
            .unwrap()
        );
    } else {
        println!(
            "{}",
            crate::install_ui::terminal_line!("{}", path.display().to_string())
        );
    }
}

// ─── path ──────────────────────────────────────────────────────────────

fn run_path(
    root: &LpmRoot,
    manifest: &GlobalManifest,
    package: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let entry = manifest.packages.get(package).ok_or_else(|| {
        LpmError::NotFound(format!(
            "package '{package}' is not globally installed. Run `lpm global list` to see installed packages."
        ))
    })?;
    let display_path = display_path_for_entry(root, entry);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "package": package,
                "version": entry.resolved,
                "source": entry.source,
                "path": display_path,
            }))
            .unwrap()
        );
    } else {
        println!("{}", sanitize_for_terminal(&display_path));
    }
    Ok(())
}

// ─── link / unlink ────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct LocalLinkBin {
    command_name: String,
    target: PathBuf,
}

#[derive(Debug, Clone)]
struct LocalLinkPackage {
    name: String,
    version: String,
    source_dir: PathBuf,
    root_relative: String,
    bins: Vec<LocalLinkBin>,
}

fn run_link(root: &LpmRoot, path: Option<&Path>, json_output: bool) -> Result<(), LpmError> {
    let mut link = load_local_link_package(path)?;
    let command_names: Vec<String> = link
        .bins
        .iter()
        .map(|bin| bin.command_name.clone())
        .collect();

    with_exclusive_lock(root.global_tx_lock(), || {
        local_transaction::recover_locked(root)?;
        let mut manifest = lpm_global::read_for(root)?;
        if manifest.pending.contains_key(&link.name) {
            return Err(LpmError::Global("a registry install for this package is still pending; finish or recover it before linking".into()));
        }
        if let Some(existing) = manifest.packages.get(&link.name) {
            let name_safe = sanitize_for_terminal(&link.name);
            return match existing.source {
                PackageSource::LocalLink => Err(LpmError::Global(format!(
                    "'{name_safe}' is already linked globally. Run `lpm global unlink {name_safe}` \
                     before linking it again."
                ))),
                _ => Err(LpmError::Global(format!(
                    "'{name_safe}' is already globally installed from the registry. Run \
                     `lpm global remove {name_safe}` before linking a local checkout."
                ))),
            };
        }

        if let Some((other_name, _)) = manifest.packages.iter().find(|(other_name, entry)| {
            *other_name != &link.name && entry.root == link.root_relative
        }) {
            return Err(LpmError::Global(format!(
                "local-link root '{}' is already used by '{}'. Rename one package or unlink the \
                 existing package first.",
                sanitize_for_terminal(&link.root_relative),
                sanitize_for_terminal(other_name),
            )));
        }

        let collisions = find_command_collisions(&manifest, &link.name, &command_names);
        if !collisions.is_empty() {
            return Err(local_link_collision_error(&link.name, &collisions));
        }

        local_transaction::link(root, &mut link, &mut manifest)
    })?;

    emit_link_success(&link, json_output);
    Ok(())
}

fn run_unlink(root: &LpmRoot, package: &str, json_output: bool) -> Result<(), LpmError> {
    let summary = with_exclusive_lock(root.global_tx_lock(), || {
        local_transaction::recover_locked(root)?;
        let mut manifest = lpm_global::read_for(root)?;
        let entry = manifest.packages.get(package).cloned().ok_or_else(|| {
            LpmError::NotFound(format!(
                "package '{}' is not globally linked. Run `lpm global list` to see installed packages.",
                sanitize_for_terminal(package),
            ))
        })?;
        if entry.source != PackageSource::LocalLink {
            return Err(LpmError::Global(format!(
                "'{}' is a registry-backed global install. Use `lpm global remove {}` to remove it.",
                sanitize_for_terminal(package),
                sanitize_for_terminal(package),
            )));
        }
        local_transaction::unlink(root, package, &mut manifest, entry)
    })?;

    emit_unlink_success(&summary, json_output);
    Ok(())
}

#[derive(Debug, Clone)]
struct UnlinkSummary {
    package: String,
    version: String,
    linked_path: Option<String>,
    commands: Vec<String>,
    retained_wrapper: Option<PathBuf>,
}

fn load_local_link_package(path: Option<&Path>) -> Result<LocalLinkPackage, LpmError> {
    let raw_dir = match path {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir().map_err(LpmError::Io)?,
    };
    let source_dir = raw_dir.canonicalize().map_err(|e| {
        LpmError::Global(format!(
            "could not resolve local package path '{}': {e}",
            sanitize_for_terminal(&raw_dir.display().to_string()),
        ))
    })?;
    if !source_dir.is_dir() {
        return Err(LpmError::Global(format!(
            "'{}' is not a directory",
            sanitize_for_terminal(&source_dir.display().to_string()),
        )));
    }

    let pkg_json = source_dir.join("package.json");
    let package = lpm_workspace::read_package_json(&pkg_json).map_err(|e| {
        LpmError::Global(format!(
            "failed to read local package manifest '{}': {e}",
            sanitize_for_terminal(&pkg_json.display().to_string()),
        ))
    })?;
    let name = package
        .name
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| {
            LpmError::Global("local package.json must declare a non-empty `name`".into())
        })?;
    let version = package
        .version
        .filter(|version| !version.trim().is_empty())
        .ok_or_else(|| {
            LpmError::Global(format!(
                "local package '{}' must declare a non-empty `version`",
                sanitize_for_terminal(&name),
            ))
        })?;
    let Some(bin_config) = package.bin else {
        return Err(LpmError::Global(format!(
            "local package '{}' exposes no `bin` entries to link",
            sanitize_for_terminal(&name),
        )));
    };

    let mut entries = bin_config.entries(&name);
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);
    if entries.is_empty() {
        return Err(LpmError::Global(format!(
            "local package '{}' exposes no non-empty `bin` entries to link",
            sanitize_for_terminal(&name),
        )));
    }

    #[cfg(any(target_os = "macos", windows))]
    {
        let mut seen = HashSet::with_capacity(entries.len());
        for (command, _) in &entries {
            if !seen.insert(command.to_ascii_lowercase()) {
                return Err(LpmError::Global(format!(
                    "local package declares colliding bin command '{}'",
                    sanitize_for_terminal(command),
                )));
            }
        }
    }
    let mut bins = Vec::with_capacity(entries.len());
    for (command_name, script_path) in entries {
        if let Err(err) = lpm_global::shim::validate_command_name(&command_name) {
            return Err(LpmError::Global(format!(
                "local package '{}' declares invalid bin command '{}': {err}",
                sanitize_for_terminal(&name),
                sanitize_for_terminal(&command_name),
            )));
        }
        let target = resolve_local_bin_target(&source_dir, &script_path)?;
        bins.push(LocalLinkBin {
            command_name,
            target,
        });
    }

    local_transaction::validate_bins(&bins)?;

    Ok(LocalLinkPackage {
        root_relative: local_link_root_relative(&name),
        name,
        version,
        source_dir,
        bins,
    })
}

fn resolve_local_bin_target(package_dir: &Path, script_path: &str) -> Result<PathBuf, LpmError> {
    let relative = normalize_relative_bin_path(script_path)?;
    let candidate = package_dir.join(&relative);
    let metadata = std::fs::metadata(&candidate).map_err(|e| {
        LpmError::Global(format!(
            "bin target '{}' does not exist or cannot be read: {e}",
            sanitize_for_terminal(&candidate.display().to_string()),
        ))
    })?;
    if !metadata.is_file() {
        return Err(LpmError::Global(format!(
            "bin target '{}' is not a file",
            sanitize_for_terminal(&candidate.display().to_string()),
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(LpmError::Global(format!(
                "bin target '{}' is not executable; make the target executable before linking",
                sanitize_for_terminal(&candidate.display().to_string()),
            )));
        }
    }
    let canonical = candidate.canonicalize().map_err(LpmError::Io)?;
    if !canonical.starts_with(package_dir) {
        return Err(LpmError::Global(format!(
            "bin target '{}' resolves outside the package directory",
            sanitize_for_terminal(&candidate.display().to_string()),
        )));
    }
    Ok(canonical)
}

fn normalize_relative_bin_path(script_path: &str) -> Result<PathBuf, LpmError> {
    if script_path.trim().is_empty() {
        return Err(LpmError::Global("bin target path must not be empty".into()));
    }
    let raw = Path::new(script_path);
    if raw.is_absolute() {
        return Err(LpmError::Global(format!(
            "bin target '{}' must be relative to the package root",
            sanitize_for_terminal(script_path),
        )));
    }
    let mut normalized = PathBuf::new();
    for component in raw.components() {
        match component {
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                return Err(LpmError::Global(format!(
                    "bin target '{}' must not contain parent-directory traversal",
                    sanitize_for_terminal(script_path),
                )));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(LpmError::Global(format!(
                    "bin target '{}' must be relative to the package root",
                    sanitize_for_terminal(script_path),
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(LpmError::Global("bin target path must not be empty".into()));
    }
    Ok(normalized)
}

fn local_link_root_relative(package_name: &str) -> String {
    let mut safe = String::with_capacity(package_name.len());
    for ch in package_name.chars() {
        match ch {
            '/' | '\\' => safe.push('+'),
            '@' | '.' | '_' | '-' | '+' => safe.push(ch),
            c if c.is_ascii_alphanumeric() => safe.push(c),
            _ => safe.push('_'),
        }
    }
    while safe.contains("..") {
        safe = safe.replace("..", "_");
    }
    if safe.is_empty() {
        safe.push_str("package");
    }
    format!("links/{safe}")
}

fn local_link_collision_error(
    package: &str,
    collisions: &[lpm_global::CommandCollision],
) -> LpmError {
    let mut lines = Vec::with_capacity(collisions.len());
    for collision in collisions {
        let via = if collision.via_alias {
            "alias owned by"
        } else {
            "owned by"
        };
        lines.push(format!(
            "{} ({via} {})",
            sanitize_for_terminal(&collision.command),
            sanitize_for_terminal(&collision.current_owner),
        ));
    }
    LpmError::Global(format!(
        "local package '{}' cannot be linked because its command name{} already exist{}: {}. \
         Remove or unlink the owning package first.",
        sanitize_for_terminal(package),
        if collisions.len() == 1 { "" } else { "s" },
        if collisions.len() == 1 { "s" } else { "" },
        lines.join(", "),
    ))
}

fn emit_link_success(link: &LocalLinkPackage, json_output: bool) {
    let commands: Vec<String> = link
        .bins
        .iter()
        .map(|bin| bin.command_name.clone())
        .collect();
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "package": link.name,
                "version": link.version,
                "path": link.source_dir.display().to_string(),
                "commands": commands,
            }))
            .unwrap()
        );
        return;
    }
    install_ui::done_untrusted(&format!(
        "Linked {}@{}",
        sanitize_for_terminal(&link.name),
        sanitize_for_terminal(&link.version),
    ));
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Path: {}",
        install_ui::dim(&sanitize_for_terminal(
            &link.source_dir.display().to_string()
        )),
    ));
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Commands: {}",
        install_ui::dim(&format_bins(&commands)),
    ));
}

fn emit_unlink_success(summary: &UnlinkSummary, json_output: bool) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "package": summary.package,
                "version": summary.version,
                "path": summary.linked_path,
                "commands": summary.commands,
                "retained_wrapper": summary.retained_wrapper,
            }))
            .unwrap()
        );
        return;
    }
    if let Some(path) = &summary.retained_wrapper {
        install_ui::warn_untrusted(&format!(
            "Preserved wrapper at {} because it contains files without verified ownership",
            path.display()
        ));
    }
    install_ui::done_untrusted(&format!(
        "Unlinked {}@{}",
        sanitize_for_terminal(&summary.package),
        sanitize_for_terminal(&summary.version),
    ));
}

fn linked_source_path(entry: &PackageEntry) -> Option<&str> {
    (entry.source == PackageSource::LocalLink)
        .then(|| entry.saved_spec.strip_prefix(LOCAL_LINK_SPEC_PREFIX))
        .flatten()
}

fn display_path_for_entry(root: &LpmRoot, entry: &PackageEntry) -> String {
    linked_source_path(entry).map_or_else(
        || root.global_root().join(&entry.root).display().to_string(),
        str::to_string,
    )
}

// ─── helpers ───────────────────────────────────────────────────────────

/// Best-effort post-commit tombstone sweep. Never fails
/// the caller and never surfaces visible output unless actual cleanup
/// happened — a janitor, not a progress report.
///
/// Shared across every user-facing global mutator (`install -g`,
/// `uninstall -g`, `global update`). Using the non-blocking
/// `try_sweep_tombstones` means parallel global commands don't stack up
/// waiting on each other's sweeps — whichever one grabs the tx lock
/// next will pick up the leftovers. `skipped_locked` is intentionally
/// not logged because under contention the NEXT command's sweep will
/// handle it and an unobservable miss isn't a problem worth narrating.
pub(crate) fn run_opportunistic_sweep(root: &LpmRoot) {
    match lpm_global::try_sweep_tombstones(root) {
        Ok(report) => {
            if !report.swept.is_empty() {
                tracing::debug!(
                    "opportunistic sweep: removed {} tombstone(s), freed {} bytes",
                    report.swept.len(),
                    report.freed_bytes
                );
            }
            for failure in &report.retained {
                tracing::debug!(
                    "opportunistic sweep: retained {} ({})",
                    failure.relative_path,
                    failure.reason
                );
            }
        }
        Err(e) => {
            tracing::debug!("opportunistic sweep failed (non-fatal): {e}");
        }
    }
}

fn dir_size(path: &Path) -> std::io::Result<u64> {
    let mut total: u64 = 0;
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_dir() {
            total = total.saturating_add(dir_size(&entry.path())?);
        } else if ft.is_file() {
            total = total.saturating_add(entry.metadata()?.len());
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_common::Timestamp;
    use lpm_global::{AliasEntry, PackageSource, write_for};
    use tempfile::TempDir;

    #[test]
    fn a_local_checkout_without_bin_entries_is_a_global_error() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::write(
            checkout.path().join("package.json"),
            r#"{"name":"no-bins","version":"1.0.0"}"#,
        )
        .unwrap();

        let error = load_local_link_package(Some(checkout.path()))
            .expect_err("a checkout without bin entries can't be linked");

        assert_eq!(error.error_code(), "global");
        assert!(error.to_string().contains("exposes no `bin` entries"));
    }

    fn scoped_lpm_home(path: &std::path::Path) -> crate::test_env::ScopedEnv {
        crate::test_env::ScopedEnv::set([("LPM_HOME", path.as_os_str().to_owned())])
    }

    fn seed(root: &LpmRoot) -> GlobalManifest {
        let mut m = GlobalManifest::default();
        m.packages.insert(
            "eslint".into(),
            PackageEntry {
                saved_spec: "^9".into(),
                resolved: "9.24.0".into(),
                integrity: "sha512-x".into(),
                source: PackageSource::UpstreamNpm,
                installed_at: Timestamp::now(),
                root: "installs/eslint@9.24.0".into(),
                commands: vec!["eslint".into()],
            },
        );
        m.aliases.insert(
            "srv".into(),
            AliasEntry {
                package: "eslint".into(),
                bin: "serve".into(),
            },
        );
        write_for(root, &m).unwrap();
        m
    }

    #[tokio::test]
    async fn list_handles_empty_manifest() {
        let tmp = TempDir::new().unwrap();
        let _env = scoped_lpm_home(tmp.path());
        let r = run(
            &lpm_registry::RegistryClient::new(),
            GlobalCmd::List {
                outdated: false,
                verbose: false,
            },
            true,
        )
        .await;
        assert!(r.is_ok());
    }

    /// `--outdated` on an empty manifest prints an
    /// "all up-to-date" (or "no globals") result and short-circuits
    /// before any registry call.
    #[tokio::test]
    async fn list_outdated_empty_manifest_returns_ok() {
        let tmp = TempDir::new().unwrap();
        let _env = scoped_lpm_home(tmp.path());
        let r = run(
            &lpm_registry::RegistryClient::new(),
            GlobalCmd::List {
                outdated: true,
                verbose: false,
            },
            true,
        )
        .await;
        // Empty manifest short-circuits before any registry call, so
        // this is the only --outdated test that doesn't need network
        // mocking. Full batch-metadata integration tests are in the
        // outdated-specific tests below (pure helpers like
        // `pick_latest_matching`) — the end-to-end network path is
        // exercised by smoke test, not unit test.
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn list_emits_seeded_packages() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed(&root);

        let _env = scoped_lpm_home(tmp.path());
        let r = run(
            &lpm_registry::RegistryClient::new(),
            GlobalCmd::List {
                outdated: false,
                verbose: true,
            },
            true,
        )
        .await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn bin_prints_bin_dir() {
        let tmp = TempDir::new().unwrap();
        let _env = scoped_lpm_home(tmp.path());
        let r = run(&lpm_registry::RegistryClient::new(), GlobalCmd::Bin, true).await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn path_succeeds_for_known_package() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        seed(&root);

        let _env = scoped_lpm_home(tmp.path());
        let r = run(
            &lpm_registry::RegistryClient::new(),
            GlobalCmd::Path {
                package: "eslint".into(),
            },
            true,
        )
        .await;
        assert!(r.is_ok());
    }

    #[tokio::test]
    async fn path_errors_for_unknown_package() {
        let tmp = TempDir::new().unwrap();
        let _env = scoped_lpm_home(tmp.path());
        let r = run(
            &lpm_registry::RegistryClient::new(),
            GlobalCmd::Path {
                package: "does-not-exist".into(),
            },
            true,
        )
        .await;
        let err = r.unwrap_err();
        assert!(format!("{err}").contains("not globally installed"));
    }

    #[test]
    fn enrich_commands_appends_aliases_owned_by_package() {
        let mut m = GlobalManifest::default();
        let entry = PackageEntry {
            saved_spec: "^1".into(),
            resolved: "1.0.0".into(),
            integrity: "sha512-z".into(),
            source: PackageSource::LpmDev,
            installed_at: Timestamp::now(),
            root: "installs/x@1.0.0".into(),
            commands: vec!["x".into()],
        };
        m.packages.insert("x".into(), entry.clone());
        m.aliases.insert(
            "y".into(),
            AliasEntry {
                package: "x".into(),
                bin: "x".into(),
            },
        );
        let cmds = enrich_commands("x", &entry, &index_alias_commands(&m));
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().any(|c| c.contains("y (alias of x)")));
    }

    // ─── pick_latest_matching ──────────────────────────────────

    use lpm_registry::PackageMetadata;

    /// Build a minimal `PackageMetadata` with the given version keys.
    /// Dist tags optional.
    fn fake_metadata(name: &str, versions: &[&str], dist_tags: &[(&str, &str)]) -> PackageMetadata {
        // PackageMetadata serde accepts a relatively narrow shape; build
        // it via JSON round-trip so this test stays decoupled from any
        // private fields the struct might have.
        let versions_json: serde_json::Value = versions
            .iter()
            .map(|v| {
                (
                    v.to_string(),
                    serde_json::json!({"name": name, "version": v}),
                )
            })
            .collect::<std::collections::HashMap<_, _>>()
            .into_iter()
            .collect();
        let dist_tags_json: serde_json::Value = dist_tags
            .iter()
            .map(|(k, v)| (k.to_string(), serde_json::json!(v)))
            .collect::<std::collections::HashMap<_, _>>()
            .into_iter()
            .collect();
        let body = serde_json::json!({
            "name": name,
            "versions": versions_json,
            "dist-tags": dist_tags_json,
        });
        serde_json::from_value(body).expect("PackageMetadata shape")
    }

    #[test]
    fn pick_latest_matching_dist_tag_resolves() {
        let meta = fake_metadata(
            "eslint",
            &["9.23.0", "9.24.0", "9.25.0-beta"],
            &[("latest", "9.24.0"), ("next", "9.25.0-beta")],
        );
        let policy = lpm_resolver::ResolverPolicy::default();
        assert_eq!(
            pick_latest_matching(&meta, "latest", &policy).unwrap(),
            "9.24.0"
        );
        assert_eq!(
            pick_latest_matching(&meta, "next", &policy).unwrap(),
            "9.25.0-beta"
        );
    }

    #[test]
    fn pick_latest_matching_exact_version_present_in_registry_passes_through() {
        let meta = fake_metadata("eslint", &["9.23.0", "9.24.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        assert_eq!(
            pick_latest_matching(&meta, "9.24.0", &policy).unwrap(),
            "9.24.0"
        );
    }

    /// An exact pin the registry no longer serves must surface as `unresolved`.
    #[test]
    fn pick_latest_matching_exact_version_missing_from_registry_surfaces_as_unresolved() {
        let meta = fake_metadata("eslint", &["9.23.0", "9.24.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        let err = pick_latest_matching(&meta, "100.0.0", &policy).unwrap_err();
        assert!(
            err.contains("registry no longer serves"),
            "missing exact pin must surface a 'no longer served' message; got: {err}"
        );
        assert!(
            err.contains("100.0.0"),
            "error must name the missing version; got: {err}"
        );
    }

    #[test]
    fn pick_latest_matching_range_picks_max_satisfying() {
        let meta = fake_metadata("eslint", &["8.99.0", "9.23.0", "9.24.0", "10.0.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        assert_eq!(
            pick_latest_matching(&meta, "^9", &policy).unwrap(),
            "9.24.0"
        );
        assert_eq!(
            pick_latest_matching(&meta, "~9.23.0", &policy).unwrap(),
            "9.23.0"
        );
    }

    #[test]
    fn pick_latest_matching_wildcard_picks_highest_overall() {
        let meta = fake_metadata("eslint", &["8.99.0", "9.24.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        assert_eq!(pick_latest_matching(&meta, "*", &policy).unwrap(), "9.24.0");
    }

    #[test]
    fn pick_latest_matching_unparseable_spec_errors() {
        let meta = fake_metadata("eslint", &["9.24.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        let err = pick_latest_matching(&meta, "not-a-version", &policy).unwrap_err();
        assert!(err.contains("not a valid range"));
    }

    #[test]
    fn pick_latest_matching_range_with_no_satisfying_version_errors() {
        let meta = fake_metadata("eslint", &["8.0.0", "8.1.0"], &[]);
        let policy = lpm_resolver::ResolverPolicy::default();
        let err = pick_latest_matching(&meta, "^9", &policy).unwrap_err();
        assert!(err.contains("no version"));
    }

    /// Manifest-controlled package / alias / version / saved-spec / install
    /// root strings are passed through `sanitize_for_terminal` before any
    /// styling reaches the terminal — a hostile registry or corrupted
    /// manifest can no longer emit OSC 8 hyperlinks, OSC 52 clipboard
    /// writes, CSI cursor manipulation, or BEL/DEL through `lpm global
    /// list` / `lpm global path` / `lpm global list --outdated`.
    #[test]
    fn sanitize_for_terminal_strips_osc_and_bel_from_global_field_payload() {
        let osc8 = "\u{1b}]8;;file:///etc/passwd\u{07}evil-pkg\u{1b}]8;;\u{07}";
        let cleaned = sanitize_for_terminal(osc8);
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains('\u{07}'));
        assert!(cleaned.contains("evil-pkg"));

        let osc52 = "pkg\u{1b}]52;c;YmFkLXBheWxvYWQ=\u{07}";
        let cleaned = sanitize_for_terminal(osc52);
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains('\u{07}'));
        assert!(cleaned.starts_with("pkg"));

        let csi = "1.0.0\u{1b}[2J\u{1b}[H";
        let cleaned = sanitize_for_terminal(csi);
        assert!(!cleaned.contains('\u{1b}'));
        assert!(cleaned.contains("1.0.0"));
    }
}
