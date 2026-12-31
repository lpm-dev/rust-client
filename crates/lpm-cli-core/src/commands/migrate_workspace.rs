//! Workspace- and platform-level manifest adjustments performed during
//! `lpm migrate`:
//!
//! 1. **Nested Yarn workspaces:** flattens `workspaces` declarations from
//!    discovered non-root members into the root `package.json` `workspaces`
//!    list so all nested members are discovered and installed.
//! 2. **Bun multi-platform binary dependencies:** moves direct `dependencies`
//!    or `devDependencies` that have `os` or `cpu` constraints in `bun.lock`
//!    into `optionalDependencies` in the owning manifest so installs succeed
//!    cross-platform without `--force`.

use lpm_common::LpmError;
use lpm_migrate::SourceKind;
use lpm_migrate::bun::BunPackagePlatform;
use lpm_workspace::{PackageJson, Workspace};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

/// Plan for flattening nested Yarn `workspaces` globs into the root manifest.
#[derive(Debug, Default)]
pub(crate) struct NestedWorkspacesPlan {
    pub(crate) globs_to_add: Vec<String>,
    /// Nested member `package.json` manifests whose `workspaces` field was
    /// flattened into the root manifest and should be cleared so member
    /// resolution and virtual-store linking walk up to the single root.
    pub(crate) flattened_source_manifests: Vec<PathBuf>,
    /// Newly discovered nested workspace member directories whose lockfiles
    /// must be backed up before recursive install runs.
    pub(crate) nested_member_dirs: Vec<PathBuf>,
    /// Newly discovered nested workspace members (with loaded manifests) so
    /// downstream migration planners (such as Yarn `patch:` migration) inspect them too.
    pub(crate) nested_members: Vec<lpm_workspace::WorkspaceMember>,
    pub(crate) warnings: Vec<String>,
}

impl NestedWorkspacesPlan {
    pub(crate) fn has_entries(&self) -> bool {
        !self.globs_to_add.is_empty()
    }
}

/// Plan for moving platform-specific direct dependencies in a Bun project into
/// `optionalDependencies` in each owning `package.json`.
#[derive(Debug, Default)]
pub(crate) struct BunPlatformDepsPlan {
    /// Owning manifest `package.json` path -> list of `(source_section, dep_name)` to move.
    pub(crate) manifest_moves: BTreeMap<PathBuf, Vec<(&'static str, String)>>,
    pub(crate) warnings: Vec<String>,
}

impl BunPlatformDepsPlan {
    pub(crate) fn has_entries(&self) -> bool {
        !self.manifest_moves.is_empty()
    }

    pub(crate) fn manifest_paths(&self) -> impl Iterator<Item = &Path> {
        self.manifest_moves.keys().map(PathBuf::as_path)
    }
}

/// Inspect a Yarn Berry workspace for non-root members that declare nested
/// `workspaces` and compute the flattened glob patterns to append to the root
/// manifest.
pub(crate) fn plan_nested_yarn_workspaces(
    source_kind: SourceKind,
    source_version: u32,
    root_dir: &Path,
    workspace: Option<&Workspace>,
) -> NestedWorkspacesPlan {
    if source_kind != SourceKind::Yarn || source_version < 2 {
        return NestedWorkspacesPlan::default();
    }
    let Some(ws) = workspace else {
        return NestedWorkspacesPlan::default();
    };

    let mut existing_globs: BTreeSet<String> = ws
        .root_package
        .workspaces
        .as_ref()
        .map(|w| {
            w.patterns()
                .iter()
                .map(|p| normalize_glob(p))
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();

    let root_exclusions = lpm_workspace::workspace_root_exclusion_globs(root_dir, &ws.root_package);

    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    visited_dirs.insert(root_dir.to_path_buf());
    let mut queue: VecDeque<(PathBuf, PackageJson)> = VecDeque::new();
    for member in &ws.members {
        if visited_dirs.insert(member.path.clone()) {
            queue.push_back((member.path.clone(), member.package.clone()));
        }
    }

    let mut plan = NestedWorkspacesPlan::default();
    while let Some((member_dir, member_pkg)) = queue.pop_front() {
        let Some(nested_ws) = member_pkg.workspaces.as_ref() else {
            continue;
        };
        let nested_patterns = nested_ws.patterns();
        if nested_patterns.is_empty() {
            continue;
        }
        let Ok(rel_member) = member_dir.strip_prefix(root_dir) else {
            continue;
        };
        let rel_prefix = rel_member.to_string_lossy().replace('\\', "/");
        if rel_prefix.is_empty() || rel_prefix == "." {
            continue;
        }

        let mut added_for_member = Vec::new();
        let mut flattened_safe_globs = Vec::new();
        for pat in nested_patterns {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_safe_nested_workspace_glob(trimmed) {
                plan.warnings.push(format!(
                    "skipped unsafe nested Yarn workspace pattern `{trimmed}` in `{rel_prefix}` (paths with `..` or absolute/rooted prefixes cannot be flattened)"
                ));
                continue;
            }
            let flattened = if let Some(negated) = trimmed.strip_prefix('!') {
                let clean = negated.trim_start_matches("./").replace('\\', "/");
                format!("!{rel_prefix}/{clean}")
            } else {
                let clean = trimmed.trim_start_matches("./").replace('\\', "/");
                format!("{rel_prefix}/{clean}")
            };
            flattened_safe_globs.push(flattened.clone());
            let normalized = normalize_glob(&flattened);
            if existing_globs.insert(normalized) {
                added_for_member.push(flattened.clone());
                plan.globs_to_add.push(flattened);
            }
        }
        if !added_for_member.is_empty() {
            plan.warnings.push(format!(
                "flattened nested Yarn workspace `{rel_prefix}` into root package.json `workspaces`: {}",
                added_for_member.join(", ")
            ));
        }
        if !flattened_safe_globs.is_empty() {
            let nested_manifest = member_dir.join("package.json");
            if !plan.flattened_source_manifests.contains(&nested_manifest) {
                plan.flattened_source_manifests.push(nested_manifest);
            }
        }

        // Apply root negative exclusions inside glob discovery so excluded
        // directories are skipped before opening/parsing their manifests.
        if !flattened_safe_globs.is_empty() {
            let mut discovery_globs = flattened_safe_globs.clone();
            discovery_globs.extend(root_exclusions.iter().cloned());
            let mut discovered_dirs: BTreeSet<PathBuf> = BTreeSet::new();
            if let Ok(sub_members) =
                lpm_workspace::discover_members_for_globs(root_dir, &discovery_globs)
            {
                for sub_member in sub_members {
                    discovered_dirs.insert(sub_member.path.clone());
                    if visited_dirs.insert(sub_member.path.clone()) {
                        plan.nested_member_dirs.push(sub_member.path.clone());
                        queue.push_back((sub_member.path.clone(), sub_member.package.clone()));
                        plan.nested_members.push(sub_member);
                    }
                }
            }
            if !root_exclusions.is_empty()
                && let Ok(unfiltered_dirs) =
                    lpm_workspace::discover_member_dirs_for_globs(root_dir, &flattened_safe_globs)
            {
                for candidate_dir in unfiltered_dirs {
                    if !discovered_dirs.contains(&candidate_dir) {
                        let rel_skipped = candidate_dir
                            .strip_prefix(root_dir)
                            .unwrap_or(&candidate_dir)
                            .to_string_lossy()
                            .replace('\\', "/");
                        plan.warnings.push(format!(
                            "skipped nested Yarn workspace member `{rel_skipped}` excluded by root workspace exclusion pattern"
                        ));
                    }
                }
            }
        }
    }

    plan
}

fn is_safe_nested_workspace_glob(raw: &str) -> bool {
    let body = raw.strip_prefix('!').unwrap_or(raw).trim();
    if body.is_empty() {
        return false;
    }
    if body.starts_with('/') || body.starts_with('\\') {
        return false;
    }
    let bytes = body.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    for segment in body.split(['/', '\\']) {
        if segment == ".." {
            return false;
        }
    }
    true
}

fn normalize_glob(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        format!("!{}", rest.trim_start_matches("./").replace('\\', "/"))
    } else {
        trimmed.trim_start_matches("./").replace('\\', "/")
    }
}

/// Apply flattened nested Yarn workspace globs into the root `package.json`,
/// preserving existing indentation and array-vs-object `workspaces` shape.
pub(crate) fn apply_nested_workspaces(
    root_pkg_path: &Path,
    plan: &NestedWorkspacesPlan,
) -> Result<(), LpmError> {
    if !plan.has_entries() {
        return Ok(());
    }
    let raw =
        lpm_common::read_text_file_capped(root_pkg_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(|e| {
                lpm_migrate::bounded_read_error(
                    format_args!("package.json at {} unreadable", root_pkg_path.display()),
                    e,
                )
            })?;
    let mut value: serde_json::Value =
        serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
    let root_obj = value
        .as_object_mut()
        .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?;
    let ws_val = root_obj
        .entry("workspaces".to_string())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let arr = match ws_val {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(obj) => obj
            .entry("packages".to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                LpmError::Migrate("package.json `workspaces.packages` is not an array".into())
            })?,
        _ => {
            return Err(LpmError::Migrate(
                "package.json `workspaces` must be an array or object".into(),
            ));
        }
    };
    let existing: BTreeSet<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(normalize_glob))
        .collect();
    for glob in &plan.globs_to_add {
        if !existing.contains(&normalize_glob(glob)) {
            arr.push(serde_json::Value::String(glob.clone()));
        }
    }
    write_json_preserving_format(root_pkg_path, &raw, &value)?;
    for nested_manifest in &plan.flattened_source_manifests {
        let nested_raw = lpm_common::read_text_file_capped(
            nested_manifest,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(|e| {
            lpm_migrate::bounded_read_error(
                format_args!("package.json at {} unreadable", nested_manifest.display()),
                e,
            )
        })?;
        let mut nested_val: serde_json::Value =
            serde_json::from_str(nested_raw.strip_prefix('\u{feff}').unwrap_or(&nested_raw))?;
        if let Some(obj) = nested_val.as_object_mut()
            && obj.remove("workspaces").is_some()
        {
            write_json_preserving_format(nested_manifest, &nested_raw, &nested_val)?;
        }
    }
    Ok(())
}

/// Plan moving platform-specific direct runtime `dependencies` (as recorded
/// with `os`/`cpu` constraints in `bun.lock`) into `optionalDependencies` in
/// each owning `package.json`. Platform-specific `devDependencies` are never
/// promoted into production `optionalDependencies` and instead emit a warning.
pub(crate) fn plan_bun_platform_deps(
    source_kind: SourceKind,
    lockfile: &lpm_lockfile::Lockfile,
    direct_pins: &lpm_migrate::DirectImporterPins,
    root_dir: &Path,
    root_pkg: &PackageJson,
    workspace: Option<&Workspace>,
) -> BunPlatformDepsPlan {
    if source_kind != SourceKind::Bun {
        return BunPlatformDepsPlan::default();
    }

    let mut platform_by_coord: BTreeMap<(&str, &str), BunPackagePlatform> = BTreeMap::new();
    let mut versions_by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for pkg in &lockfile.packages {
        versions_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push(pkg.version.as_str());
        if !pkg.os.is_empty() || !pkg.cpu.is_empty() {
            platform_by_coord.insert(
                (pkg.name.as_str(), pkg.version.as_str()),
                BunPackagePlatform {
                    os: pkg.os.clone(),
                    cpu: pkg.cpu.clone(),
                },
            );
        }
    }
    if platform_by_coord.is_empty() {
        return BunPlatformDepsPlan::default();
    }

    let is_dep_platform_specific = |importer: &str, dep_name: &str, target: &str| -> bool {
        if let Some(pinned_ver) = direct_pins
            .get(importer)
            .and_then(|pins| pins.get(dep_name))
        {
            return platform_by_coord
                .get(&(target, pinned_ver.as_str()))
                .is_some_and(BunPackagePlatform::is_platform_specific);
        }
        versions_by_name.get(target).is_some_and(|versions| {
            !versions.is_empty()
                && versions.iter().all(|ver| {
                    platform_by_coord
                        .get(&(target, *ver))
                        .is_some_and(BunPackagePlatform::is_platform_specific)
                })
        })
    };

    let mut manifests: Vec<(String, String, PathBuf, &PackageJson)> = vec![(
        ".".to_owned(),
        "package.json".to_owned(),
        root_dir.join("package.json"),
        root_pkg,
    )];
    if let Some(ws) = workspace {
        for member in &ws.members {
            let importer_key = member.path.strip_prefix(root_dir).ok().map_or_else(
                || ".".to_owned(),
                |r| r.to_string_lossy().replace('\\', "/"),
            );
            let display_name = if importer_key == "." {
                "package.json".to_owned()
            } else {
                format!("{importer_key}/package.json")
            };
            manifests.push((
                importer_key,
                display_name,
                member.path.join("package.json"),
                &member.package,
            ));
        }
    }

    let mut plan = BunPlatformDepsPlan::default();
    for (importer_key, display_name, manifest_path, pkg) in manifests {
        let mut moves: Vec<(&'static str, String)> = Vec::new();
        let mut dep_names: Vec<&String> = pkg.dependencies.keys().collect();
        dep_names.sort();
        for dep_name in dep_names {
            let spec = &pkg.dependencies[dep_name];
            let target = npm_alias_target(dep_name, spec);
            if is_dep_platform_specific(&importer_key, dep_name, target) {
                moves.push(("dependencies", dep_name.clone()));
            }
        }
        if !moves.is_empty() {
            let moved_names: Vec<&str> = moves.iter().map(|(_, n)| n.as_str()).collect();
            plan.warnings.push(format!(
                "moved platform-specific Bun dependenc{} in `{display_name}` to `optionalDependencies` for cross-platform installs: {}",
                if moved_names.len() == 1 { "y" } else { "ies" },
                moved_names.join(", ")
            ));
            plan.manifest_moves.insert(manifest_path, moves);
        }

        let mut dev_platform_deps: Vec<&str> = Vec::new();
        let mut dev_names: Vec<&String> = pkg.dev_dependencies.keys().collect();
        dev_names.sort();
        for dep_name in dev_names {
            let spec = &pkg.dev_dependencies[dep_name];
            let target = npm_alias_target(dep_name, spec);
            if is_dep_platform_specific(&importer_key, dep_name, target) {
                dev_platform_deps.push(dep_name.as_str());
            }
        }
        if !dev_platform_deps.is_empty() {
            plan.warnings.push(format!(
                "kept platform-specific Bun `devDependencies` in `{display_name}` out of production `optionalDependencies`: {} (move manually if needed cross-platform)",
                dev_platform_deps.join(", ")
            ));
        }
    }
    plan
}

fn npm_alias_target<'a>(dep_name: &'a str, spec: &'a str) -> &'a str {
    let Some(rest) = spec.trim().strip_prefix("npm:") else {
        return dep_name;
    };
    match rest
        .char_indices()
        .find(|&(i, c)| c == '@' && i > 0)
        .map(|(i, _)| i)
    {
        Some(at) => &rest[..at],
        None if !rest.is_empty() => rest,
        None => dep_name,
    }
}

/// Apply planned Bun platform dependency moves to each owning `package.json`,
/// preserving existing JSON formatting.
pub(crate) fn apply_bun_platform_deps(plan: &BunPlatformDepsPlan) -> Result<(), LpmError> {
    for (manifest_path, moves) in &plan.manifest_moves {
        let raw = lpm_common::read_text_file_capped(
            manifest_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(|e| {
            lpm_migrate::bounded_read_error(
                format_args!("package.json at {} unreadable", manifest_path.display()),
                e,
            )
        })?;
        let mut value: serde_json::Value =
            serde_json::from_str(raw.strip_prefix('\u{feff}').unwrap_or(&raw))?;
        let root_obj = value
            .as_object_mut()
            .ok_or_else(|| LpmError::Migrate("package.json root is not an object".into()))?;
        let mut moved_entries: Vec<(String, serde_json::Value)> = Vec::new();
        for (section, dep_name) in moves {
            if let Some(section_obj) = root_obj.get_mut(*section).and_then(|v| v.as_object_mut())
                && let Some(spec_val) = section_obj.remove(dep_name)
            {
                moved_entries.push((dep_name.clone(), spec_val));
            }
        }
        if !moved_entries.is_empty() {
            let opt_obj = root_obj
                .entry("optionalDependencies".to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .ok_or_else(|| {
                    LpmError::Migrate("package.json `optionalDependencies` is not an object".into())
                })?;
            for (name, spec_val) in moved_entries {
                opt_obj.entry(name).or_insert(spec_val);
            }
            write_json_preserving_format(manifest_path, &raw, &value)?;
        }
    }
    Ok(())
}

fn detect_json_indent(raw: &str) -> &[u8] {
    for line in raw.lines().skip(1) {
        if line.starts_with('\t') {
            return b"\t";
        }
        let spaces = line.bytes().take_while(|b| *b == b' ').count();
        if spaces >= 4 {
            return b"    ";
        }
        if spaces >= 2 {
            return b"  ";
        }
    }
    b"  "
}

fn write_json_preserving_format(
    path: &Path,
    original_raw: &str,
    value: &serde_json::Value,
) -> Result<(), LpmError> {
    let indent = detect_json_indent(original_raw);
    let mut buf = Vec::with_capacity(original_raw.len() + 128);
    let formatter = serde_json::ser::PrettyFormatter::with_indent(indent);
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    value
        .serialize(&mut ser)
        .map_err(|e| LpmError::Internal(format!("failed to serialize package.json: {e}")))?;
    let mut rendered = String::from_utf8(buf)
        .map_err(|e| LpmError::Internal(format!("serialized package.json was not UTF-8: {e}")))?;
    if original_raw.contains("\r\n") {
        rendered = rendered.replace('\n', "\r\n");
        if original_raw.ends_with("\r\n") || !rendered.ends_with("\r\n") {
            rendered.push_str("\r\n");
        }
    } else if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    lpm_common::write_file_atomic(path, rendered.as_bytes()).map_err(LpmError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn flattens_nested_yarn_workspaces_preserving_indent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            "{\n    \"name\": \"root\",\n    \"private\": true,\n    \"workspaces\": [\n        \"packages/*\"\n    ]\n}\n",
        )
        .unwrap();
        let nested_root = root.join("packages/suite");
        let sub_pkg = nested_root.join("sub/leaf");
        fs::create_dir_all(&sub_pkg).unwrap();
        fs::write(
            nested_root.join("package.json"),
            r#"{"name": "suite", "workspaces": ["sub/*"]}"#,
        )
        .unwrap();
        fs::write(sub_pkg.join("package.json"), r#"{"name": "leaf"}"#).unwrap();

        let ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        // Yarn v1 must NOT flatten nested workspaces.
        let v1_plan = plan_nested_yarn_workspaces(SourceKind::Yarn, 1, root, Some(&ws));
        assert!(!v1_plan.has_entries());

        let plan = plan_nested_yarn_workspaces(SourceKind::Yarn, 2, root, Some(&ws));
        assert_eq!(plan.globs_to_add, vec!["packages/suite/sub/*".to_string()]);
        assert_eq!(plan.nested_member_dirs, vec![sub_pkg]);
        assert_eq!(plan.warnings.len(), 1);

        apply_nested_workspaces(&root.join("package.json"), &plan).unwrap();
        let updated_raw = fs::read_to_string(root.join("package.json")).unwrap();
        assert!(updated_raw.contains("    \"workspaces\""), "{updated_raw}");

        let rediscovered = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let names: Vec<&str> = rediscovered
            .members
            .iter()
            .filter_map(|m| m.package.name.as_deref())
            .collect();
        assert!(names.contains(&"suite"), "{names:?}");
        assert!(names.contains(&"leaf"), "{names:?}");
    }

    #[test]
    fn nested_yarn_workspace_rejects_parent_and_absolute_globs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            r#"{"name": "root", "private": true, "workspaces": ["packages/*"]}"#,
        )
        .unwrap();
        let nested_root = root.join("packages/suite");
        let leaf = nested_root.join("sub/leaf");
        fs::create_dir_all(&leaf).unwrap();
        fs::write(
            nested_root.join("package.json"),
            r#"{"name": "suite", "workspaces": ["../outside/*", "/etc/*", "sub/*"]}"#,
        )
        .unwrap();
        fs::write(
            leaf.join("package.json"),
            r#"{"name": "leaf", "version": "1.0.0"}"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let plan = plan_nested_yarn_workspaces(SourceKind::Yarn, 2, root, Some(&ws));
        assert_eq!(plan.globs_to_add, vec!["packages/suite/sub/*".to_string()]);
        assert!(
            plan.nested_member_dirs
                .iter()
                .any(|p| p.ends_with("packages/suite/sub/leaf")),
            "safe nested glob sub/* must still discover sub/leaf for backup and pins: {:?}",
            plan.nested_member_dirs
        );
        assert!(plan.warnings.iter().any(|w| w.contains("../outside/*")));
        assert!(plan.warnings.iter().any(|w| w.contains("/etc/*")));
    }

    #[test]
    fn nested_yarn_workspace_respects_root_negative_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            r#"{"name": "root", "private": true, "workspaces": ["packages/*", "!packages/suite/sub/ignored"]}"#,
        )
        .unwrap();
        let suite = root.join("packages/suite");
        let kept = suite.join("sub/kept");
        let ignored = suite.join("sub/ignored");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&ignored).unwrap();
        fs::write(
            suite.join("package.json"),
            r#"{"name": "suite", "workspaces": ["sub/*"]}"#,
        )
        .unwrap();
        fs::write(
            kept.join("package.json"),
            r#"{"name": "kept", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            ignored.join("package.json"),
            r#"{"name": "ignored", "version": "1.0.0"}"#,
        )
        .unwrap();

        let ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let plan = plan_nested_yarn_workspaces(SourceKind::Yarn, 2, root, Some(&ws));
        assert!(
            plan.nested_member_dirs
                .iter()
                .any(|p| p.ends_with("packages/suite/sub/kept")),
            "non-excluded nested member must be included: {:?}",
            plan.nested_member_dirs
        );
        assert!(
            !plan
                .nested_member_dirs
                .iter()
                .any(|p| p.ends_with("packages/suite/sub/ignored")),
            "root-excluded nested member must NOT be included: {:?}",
            plan.nested_member_dirs
        );
    }

    #[test]
    fn nested_yarn_workspace_skips_excluded_malformed_manifest_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            r#"{"name": "root", "private": true, "workspaces": ["packages/*", "!packages/suite/sub/ignored"]}"#,
        )
        .unwrap();
        fs::write(
            root.join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n  - '!packages/suite/sub/yaml-ignored'\n",
        )
        .unwrap();
        let suite = root.join("packages/suite");
        let kept = suite.join("sub/kept");
        let ignored = suite.join("sub/ignored");
        let yaml_ignored = suite.join("sub/yaml-ignored");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&ignored).unwrap();
        fs::create_dir_all(&yaml_ignored).unwrap();
        fs::write(
            suite.join("package.json"),
            r#"{"name": "suite", "workspaces": ["sub/*"]}"#,
        )
        .unwrap();
        fs::write(
            kept.join("package.json"),
            r#"{"name": "kept", "version": "1.0.0"}"#,
        )
        .unwrap();
        // Malformed JSON inside excluded directories must never break discovery.
        fs::write(ignored.join("package.json"), "{ invalid json").unwrap();
        fs::write(yaml_ignored.join("package.json"), "{ also invalid").unwrap();

        let ws = lpm_workspace::discover_workspace(root).unwrap().unwrap();
        let plan = plan_nested_yarn_workspaces(SourceKind::Yarn, 2, root, Some(&ws));
        assert!(
            plan.nested_member_dirs
                .iter()
                .any(|p| p.ends_with("packages/suite/sub/kept")),
            "valid non-excluded nested member must be discovered even when excluded siblings are malformed: {:?}",
            plan.nested_member_dirs
        );
        assert!(
            !plan
                .nested_member_dirs
                .iter()
                .any(|p| p.ends_with("packages/suite/sub/ignored")
                    || p.ends_with("packages/suite/sub/yaml-ignored")),
            "excluded nested members must not be discovered: {:?}",
            plan.nested_member_dirs
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("packages/suite/sub/ignored")),
            "plan warnings must name excluded nested member from package.json: {:?}",
            plan.warnings
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.contains("packages/suite/sub/yaml-ignored")),
            "plan warnings must name excluded nested member from pnpm-workspace.yaml: {:?}",
            plan.warnings
        );
    }

    #[test]
    fn moves_platform_specific_bun_runtime_deps_only_and_never_promotes_dev_deps() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("package.json"),
            "{\n  \"name\": \"bun-app\",\n  \"dependencies\": {\n    \"ms\": \"^2.1.3\",\n    \"@esbuild/darwin-arm64\": \"0.25.0\"\n  },\n  \"devDependencies\": {\n    \"@biomejs/cli-darwin-arm64\": \"1.9.0\"\n  }\n}\n",
        )
        .unwrap();
        let root_pkg = lpm_workspace::read_package_json(&root.join("package.json")).unwrap();

        let mut lockfile = lpm_lockfile::Lockfile::default();
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "@esbuild/darwin-arm64".to_string(),
            version: "0.25.0".to_string(),
            os: vec!["darwin".to_string()],
            cpu: vec!["arm64".to_string()],
            ..Default::default()
        });
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "@biomejs/cli-darwin-arm64".to_string(),
            version: "1.9.0".to_string(),
            os: vec!["darwin".to_string()],
            cpu: vec!["arm64".to_string()],
            ..Default::default()
        });
        lockfile.packages.push(lpm_lockfile::LockedPackage {
            name: "ms".to_string(),
            version: "2.1.3".to_string(),
            ..Default::default()
        });

        let direct_pins = lpm_migrate::DirectImporterPins::new();
        let plan = plan_bun_platform_deps(
            SourceKind::Bun,
            &lockfile,
            &direct_pins,
            root,
            &root_pkg,
            None,
        );
        assert!(plan.has_entries());
        assert_eq!(plan.warnings.len(), 2);
        apply_bun_platform_deps(&plan).unwrap();

        let updated = lpm_workspace::read_package_json(&root.join("package.json")).unwrap();
        assert!(!updated.dependencies.contains_key("@esbuild/darwin-arm64"));
        assert_eq!(
            updated
                .optional_dependencies
                .get("@esbuild/darwin-arm64")
                .map(String::as_str),
            Some("0.25.0")
        );
        assert_eq!(
            updated
                .dev_dependencies
                .get("@biomejs/cli-darwin-arm64")
                .map(String::as_str),
            Some("1.9.0"),
            "devDependencies must NOT be promoted into production optionalDependencies"
        );
        assert!(
            !updated
                .optional_dependencies
                .contains_key("@biomejs/cli-darwin-arm64")
        );
        assert_eq!(
            updated.dependencies.get("ms").map(String::as_str),
            Some("^2.1.3")
        );
    }
}
