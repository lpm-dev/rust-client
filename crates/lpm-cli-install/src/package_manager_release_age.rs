//! A minimum release age configured for npm or pnpm.
//!
//! A team that made its package manager wait before it installs a new
//! release keeps that wait when it installs with LPM, which has none by
//! default. LPM's own settings decide over this one (see
//! [`crate::release_age_config`]).

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use lpm_semver::{PolicyExclusionSelector, parse_policy_exclusion_selector};

const SECS_PER_DAY: f64 = 86_400.0;
const SECS_PER_MINUTE: f64 = 60.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageManagerReleaseAge {
    pub secs: u64,
    pub exclude: Vec<String>,
    /// Whether packages with no mature version in range fail install (`true`,
    /// the default) or fall back to an immature version (`minimumReleaseAgeStrict: false`).
    pub strict: bool,
    /// The setting, as a message names it.
    pub setting: &'static str,
}

/// The longer wait of the ones npm and pnpm are configured with for the
/// project, or `None` when neither is. With both, only a package that both
/// exclude skips it.
///
/// A setting's value may come from an environment variable that holds a
/// secret, so warnings name the setting and never show its value.
pub fn read(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    json_output: bool,
) -> Option<PackageManagerReleaseAge> {
    struct OfWorkspace(Option<PackageManagerReleaseAge>);
    let workspace = crate::workspace_discovery_cache::active_workspace(project_dir)
        .filter(|workspace| workspace_root.unwrap_or(project_dir) == workspace.root);
    let Some(workspace) = workspace else {
        return read_files(project_dir, workspace_root, json_output);
    };
    // The members follow the root's settings.
    let read = || {
        let found = read_files(&workspace.root, None, json_output);
        Ok::<_, std::convert::Infallible>(OfWorkspace(found))
    };
    match crate::workspace_discovery_cache::memoized(&workspace, read) {
        Ok(found) => found.0.clone(),
        Err(never) => match never {},
    }
}

fn read_files(
    project_dir: &Path,
    workspace_root: Option<&Path>,
    json_output: bool,
) -> Option<PackageManagerReleaseAge> {
    let warn = |message: String| warn_once(message, json_output);
    let [
        npm_days,
        npm_exclude,
        pnpm_minutes,
        pnpm_exclude,
        pnpm_strict_npmrc,
    ] = lpm_registry::NpmrcConfig::read_settings(
        project_dir,
        lpm_common::npm_home_dir().as_deref(),
        [
            "min-release-age",
            "min-release-age-exclude",
            "minimum-release-age",
            "minimum-release-age-exclude",
            "minimum-release-age-strict",
        ],
    );
    let workspace_file =
        lpm_workspace::read_pnpm_workspace_release_age(workspace_root.unwrap_or(project_dir));
    let last = |values: Option<Vec<String>>| values.and_then(|mut values| values.pop());
    let npmrc_strict =
        last(pnpm_strict_npmrc).and_then(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });
    let (pnpm_minutes, pnpm_exclude, pnpm_strict) = match workspace_file {
        Some(file) => (
            file.minutes.or_else(|| last(pnpm_minutes)),
            file.exclude.or(pnpm_exclude).unwrap_or_default(),
            file.strict.or(npmrc_strict).unwrap_or(true),
        ),
        None => (
            last(pnpm_minutes),
            pnpm_exclude.unwrap_or_default(),
            npmrc_strict.unwrap_or(true),
        ),
    };
    [
        (
            "npm's min-release-age",
            "days",
            SECS_PER_DAY,
            last(npm_days),
            npm_exclude.unwrap_or_default(),
            true,
        ),
        (
            "pnpm's minimumReleaseAge",
            "minutes",
            SECS_PER_MINUTE,
            pnpm_minutes,
            pnpm_exclude,
            pnpm_strict,
        ),
    ]
    .into_iter()
    .filter_map(|(setting, unit, unit_secs, value, exclude, strict)| {
        let Some(secs) = parse_age(&value?, unit_secs) else {
            warn(format!(
                "{setting} is not a number of {unit}, so it is ignored"
            ));
            return None;
        };
        if secs == 0 {
            return None;
        }
        let (exclude, rejected) = exclusions(&exclude);
        if rejected > 0 {
            warn(format!(
                "LPM can't apply {rejected} of the packages excluded from {setting}, so they wait too. It reads `name`, `name@1.0.0` and `@scope/*`"
            ));
        }
        Some(PackageManagerReleaseAge {
            secs,
            exclude,
            strict,
            setting,
        })
    })
    .reduce(|one, other| {
        let exclude = excluded_by_both(&one.exclude, &other.exclude);
        let strict = one.strict || other.strict;
        let longer = if other.secs > one.secs { other } else { one };
        PackageManagerReleaseAge {
            exclude,
            strict,
            ..longer
        }
    })
}

fn parse_age(value: &str, unit_secs: f64) -> Option<u64> {
    let value: f64 = value.trim().parse().ok()?;
    (value.is_finite() && value >= 0.0).then(|| (value * unit_secs).round() as u64)
}

/// The exclusions LPM can apply, and how many it can't: npm lists names in
/// one comma-separated value or several, and pnpm several versions of a
/// package as `name@1.0.0 || 1.0.1`.
fn exclusions(entries: &[String]) -> (Vec<String>, usize) {
    let mut accepted = Vec::new();
    let mut rejected = 0;
    for entry in entries.iter().flat_map(|entry| entry.split(',')) {
        let entry = entry.trim();
        let mut versions = entry.split("||").map(str::trim);
        let first = versions.next().unwrap_or_default();
        if first.is_empty() || first.starts_with("crate:") {
            continue;
        }
        let package = first
            .rfind('@')
            .filter(|&at| at > 0)
            .map_or(first, |at| &first[..at]);
        let selectors = std::iter::once(first.to_string())
            .chain(versions.map(|version| format!("{package}@{version}")));
        for selector in selectors {
            match parse_policy_exclusion_selector(&selector) {
                Ok(_) if !selector.starts_with('!') => accepted.push(selector),
                _ => rejected += 1,
            }
        }
    }
    (accepted, rejected)
}

/// Each exclusion of one list that the other covers.
fn excluded_by_both(one: &[String], other: &[String]) -> Vec<String> {
    let covered = |entry: &str, by: &[String]| {
        by.iter().any(|wider| {
            match (
                parse_policy_exclusion_selector(wider),
                parse_policy_exclusion_selector(entry),
            ) {
                (Ok(wider), Ok(entry)) => covers(&wider, &entry),
                _ => false,
            }
        })
    };
    let mut both: Vec<String> = one
        .iter()
        .filter(|entry| covered(entry, other))
        .chain(other.iter().filter(|entry| covered(entry, one)))
        .cloned()
        .collect();
    both.sort_unstable();
    both.dedup();
    both
}

fn covers(wider: &PolicyExclusionSelector, entry: &PolicyExclusionSelector) -> bool {
    use PolicyExclusionSelector::{Package, Scope, Version};
    match (wider, entry) {
        (Scope(scope), Package(package) | Version { package, .. }) => package
            .strip_prefix(scope)
            .is_some_and(|name| name.starts_with('/')),
        (Package(wider), Package(package) | Version { package, .. }) => wider == package,
        _ => wider == entry,
    }
}

/// Says why an install may pick an older version than the newest, once for
/// all members of a workspace.
pub fn announce(setting: &str, secs: u64) {
    let message = format!(
        "New releases wait {} before they install ({setting})",
        crate::release_age_config::describe_minimum_release_age(secs)
    );
    if first_time(&message) {
        crate::install_ui::phase_untrusted(&message);
    }
}

/// An install resolves its release age more than once, and each member of a
/// workspace does.
fn warn_once(message: String, json_output: bool) {
    if json_output {
        tracing::warn!("{message}");
    } else if first_time(&message) {
        crate::install_ui::warn_untrusted(&message);
    }
}

fn first_time(message: &str) -> bool {
    static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);
    SEEN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(HashSet::new)
        .insert(message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_age_is_a_number_of_the_settings_unit() {
        for (value, unit, secs) in [
            ("7", SECS_PER_DAY, Some(604_800)),
            ("0.5", SECS_PER_DAY, Some(43_200)),
            ("1440", SECS_PER_MINUTE, Some(86_400)),
            ("0", SECS_PER_DAY, Some(0)),
            ("-1", SECS_PER_DAY, None),
            ("7d", SECS_PER_DAY, None),
            ("inf", SECS_PER_DAY, None),
            ("", SECS_PER_DAY, None),
        ] {
            assert_eq!(parse_age(value, unit), secs, "{value:?}");
        }
    }

    #[test]
    fn exclusions_lpm_cannot_apply_are_counted_and_the_others_kept() {
        let entries = [
            "react, @acme/*",
            "@acme/ui@1.0.0 || 1.0.1",
            "crate:serde",
            "my-*",
            "!react",
        ]
        .map(String::from);

        let (accepted, rejected) = exclusions(&entries);

        assert_eq!(
            accepted,
            ["react", "@acme/*", "@acme/ui@1.0.0", "@acme/ui@1.0.1"]
        );
        assert_eq!(rejected, 2);
    }

    #[test]
    fn a_package_is_excluded_by_both_lists_when_each_covers_it() {
        let list = |entries: &[&str]| entries.iter().map(|entry| entry.to_string()).collect();
        let npm: Vec<String> = list(&["react", "@acme/*", "vite@8.0.0", "left-pad"]);
        let pnpm: Vec<String> = list(&["react@19.0.0", "@acme/ui", "vite", "@acme-labs/ui"]);

        for (one, other) in [(&npm, &pnpm), (&pnpm, &npm)] {
            assert_eq!(
                excluded_by_both(one, other),
                ["@acme/ui", "react@19.0.0", "vite@8.0.0"]
            );
        }
        assert!(excluded_by_both(&npm, &[]).is_empty());
    }

    #[test]
    fn pnpm_workspace_yaml_minimum_release_age_strict_false_is_propagated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nminimumReleaseAge: 1440\nminimumReleaseAgeStrict: false\n",
        )
        .unwrap();
        let resolved = read(dir.path(), None, false).expect("pnpm release age should parse");
        assert_eq!(resolved.secs, 1440 * 60);
        assert!(!resolved.strict);
    }

    #[test]
    fn npmrc_minimum_release_age_strict_false_is_propagated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            dir.path().join(".npmrc"),
            "minimum-release-age=1440\nminimum-release-age-strict=false\n",
        )
        .unwrap();
        let resolved = read(dir.path(), None, false).expect("npmrc release age should parse");
        assert_eq!(resolved.secs, 1440 * 60);
        assert!(!resolved.strict);
    }

    #[test]
    fn pnpm_workspace_yaml_only_exclude_combines_with_npmrc_release_age() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(dir.path().join(".npmrc"), "minimum-release-age=1440\n").unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nminimumReleaseAgeExclude:\n  - react\n",
        )
        .unwrap();
        let resolved = read(dir.path(), None, false).expect("pnpm release age should parse");
        assert_eq!(resolved.secs, 1440 * 60);
        assert_eq!(resolved.exclude, vec!["react".to_string()]);
    }

    #[test]
    fn pnpm_workspace_yaml_empty_exclude_clears_npmrc_exclusions_while_omitted_inherits() {
        let cleared_dir = tempfile::tempdir().unwrap();
        std::fs::write(cleared_dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        std::fs::write(
            cleared_dir.path().join(".npmrc"),
            "minimum-release-age=1440\nminimum-release-age-exclude=lodash\n",
        )
        .unwrap();
        std::fs::write(
            cleared_dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nminimumReleaseAgeExclude: []\n",
        )
        .unwrap();
        let cleared = read(cleared_dir.path(), None, false).expect("release age should parse");
        assert_eq!(cleared.secs, 1440 * 60);
        assert!(
            cleared.exclude.is_empty(),
            "explicit empty YAML minimumReleaseAgeExclude: [] must clear .npmrc exclusions"
        );

        let inherited_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            inherited_dir.path().join("package.json"),
            r#"{"name":"app"}"#,
        )
        .unwrap();
        std::fs::write(
            inherited_dir.path().join(".npmrc"),
            "minimum-release-age-exclude=lodash\n",
        )
        .unwrap();
        std::fs::write(
            inherited_dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - packages/*\nminimumReleaseAge: 1440\n",
        )
        .unwrap();
        let inherited = read(inherited_dir.path(), None, false).expect("release age should parse");
        assert_eq!(inherited.secs, 1440 * 60);
        assert_eq!(inherited.exclude, vec!["lodash".to_string()]);
    }
}
