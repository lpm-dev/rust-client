//! Consumer Swift project discovery and active manifest selection.

use lpm_common::LpmError;
use lpm_registry::SwiftToolsVersion;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NearestProjectKind {
    JavaScript,
    Swift,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SwiftProject {
    Spm {
        root: PathBuf,
        active_manifest: PathBuf,
        resolved: PathBuf,
    },
    Xcode {
        root: PathBuf,
        project: PathBuf,
        wrapper_root: PathBuf,
        wrapper_manifest: PathBuf,
    },
}

pub(crate) fn min_registry_tools_version() -> SwiftToolsVersion {
    SwiftToolsVersion::parse("5.7.0").expect("valid minimum Swift registry tools version")
}

/// Queries the active SwiftPM tools version from `swift` (or `xcrun swift` for Xcode).
pub(crate) fn swift_tools_version(xcode: bool) -> Result<SwiftToolsVersion, LpmError> {
    let mut command = if xcode {
        let mut command = std::process::Command::new("xcrun");
        super::sanitize_swift_environment(&mut command);
        command.arg("swift");
        command
    } else {
        super::swift_command()
    };
    command.args(["package", "--version"]);
    let output = super::run_bounded_swift_output(command, "SwiftPM tools version")?;
    let text = String::from_utf8_lossy(&output.stdout);
    if output.status.success()
        && let Some(version) = text
            .trim()
            .split_once("Swift Package Manager - Swift ")
            .filter(|(vendor, _)| {
                vendor.len() <= 64
                    && vendor
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '.'))
            })
            .map(|(_, version)| version)
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.split('-').next())
            .and_then(SwiftToolsVersion::parse)
    {
        return Ok(version);
    }
    Err(LpmError::Swift(
        "Cannot determine the SwiftPM tools version. Check that the selected Swift toolchain is installed."
            .into(),
    ))
}

struct SwiftLines<'a> {
    rest: &'a str,
}

impl<'a> Iterator for SwiftLines<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let bytes = self.rest.as_bytes();
        for (idx, &byte) in bytes.iter().enumerate() {
            if byte == b'\r' {
                let line = &self.rest[..idx];
                let advance = if bytes.get(idx + 1) == Some(&b'\n') {
                    idx + 2
                } else {
                    idx + 1
                };
                self.rest = &self.rest[advance..];
                return Some(line);
            }
            if byte == b'\n' {
                let line = &self.rest[..idx];
                self.rest = &self.rest[idx + 1..];
                return Some(line);
            }
        }
        let line = self.rest;
        self.rest = "";
        Some(line)
    }
}

fn is_valid_semver_qualifier_suffix(suffix: &str) -> bool {
    // Allow `-prerelease`, `+build`, or `-prerelease+build` where each
    // dot-separated identifier is non-empty ASCII alphanumeric or `-`.
    let rest = if let Some(after_dash) = suffix.strip_prefix('-') {
        let (pre, build) = match after_dash.split_once('+') {
            Some((pre, build)) => (pre, Some(build)),
            None => (after_dash, None),
        };
        if pre.is_empty()
            || pre.split('.').any(|id| {
                id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return false;
        }
        build
    } else if let Some(build) = suffix.strip_prefix('+') {
        Some(build)
    } else {
        return false;
    };
    if let Some(build) = rest
        && (build.is_empty()
            || build.split('.').any(|id| {
                id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return false;
    }
    true
}

fn parse_tools_version_comment_line(line: &str) -> Option<(String, SwiftToolsVersion)> {
    const PREFIX: &str = "swift-tools-version:";
    let trimmed = line.trim_start();
    let after_slashes = trimmed.strip_prefix("//")?.trim_start();
    let prefix = after_slashes.get(..PREFIX.len())?;
    if !prefix.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let rest = after_slashes[PREFIX.len()..].trim_start();
    let spec = rest.split(';').next()?.trim_end();
    if spec.is_empty() || spec.chars().any(char::is_whitespace) {
        return None;
    }
    let (core, qualifier) = match spec.find(['-', '+']) {
        Some(idx) => (&spec[..idx], Some(&spec[idx..])),
        None => (spec, None),
    };
    if let Some(suffix) = qualifier
        && !is_valid_semver_qualifier_suffix(suffix)
    {
        return None;
    }
    let parsed = SwiftToolsVersion::parse(core)?;
    Some((spec.to_owned(), parsed))
}

/// Parses the `// swift-tools-version:` declaration from a Swift manifest
/// matching SwiftPM 6.4.4 rules:
/// - Splits lines on `\r\n`, `\n`, and bare `\r`.
/// - Trims Unicode whitespace (including NBSP) and skips leading blank lines.
/// - Accepts any valid version (including semver prerelease/build qualifiers)
///   on the first non-blank line (case-insensitive).
/// - On later lines (after comments or code), accepts a tools-version header
///   only when its parsed version is `>= 6.0`.
pub(crate) fn parse_swift_tools_version_header(
    content: &str,
) -> Option<(String, SwiftToolsVersion)> {
    let src = lpm_common::strip_utf8_bom_str(content);
    let mut non_blank_lines = SwiftLines { rest: src }.filter(|line| !line.trim().is_empty());
    let first = non_blank_lines.next()?;
    if let Some(found) = parse_tools_version_comment_line(first) {
        return Some(found);
    }
    let v6 = SwiftToolsVersion::parse("6.0.0").expect("valid Swift 6.0 tools version");
    for line in non_blank_lines {
        if let Some((raw, parsed)) = parse_tools_version_comment_line(line) {
            return (parsed >= v6).then_some((raw, parsed));
        }
    }
    None
}

/// Verifies that an SPM consumer manifest declares a tools version supporting SE-0292 registries.
pub(crate) fn ensure_manifest_supports_registry(manifest_path: &Path) -> Result<(), LpmError> {
    let label = manifest_display_name(manifest_path);
    let content = super::read_managed_text(manifest_path, &label)?;
    match parse_swift_tools_version_header(&content) {
        Some((raw, version)) if version < min_registry_tools_version() => {
            Err(LpmError::Swift(format!(
                "{label} declares `// swift-tools-version: {raw}`, but SE-0292 Swift package registry dependencies require `// swift-tools-version: 5.7` or later. Update the tools version in {label} before installing."
            )))
        }
        None => Err(LpmError::Swift(format!(
            "{label} is missing a `// swift-tools-version:` header; SE-0292 Swift package registry dependencies require `// swift-tools-version: 5.7` or later. Add a tools-version header to {label} before installing."
        ))),
        Some(_) => Ok(()),
    }
}

pub(crate) fn manifest_display_name(manifest_path: &Path) -> String {
    manifest_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Package.swift".to_owned())
}

fn is_versioned_manifest_filename(name: &str) -> bool {
    name.starts_with("Package@swift-") && name.ends_with(".swift")
}

fn parse_versioned_manifest_suffix(name: &str) -> Option<(SwiftToolsVersion, usize)> {
    let suffix = name
        .strip_prefix("Package@swift-")
        .and_then(|value| value.strip_suffix(".swift"))?;
    let parts: Vec<&str> = suffix.split('.').collect();
    if suffix.is_empty()
        || parts
            .iter()
            .any(|part| part.len() > 1 && part.starts_with('0'))
    {
        return None;
    }
    let version = SwiftToolsVersion::parse(suffix)?;
    Some((version, parts.len()))
}

/// Checks whether `dir` directly contains a base `Package.swift` manifest.
/// SwiftPM requires `Package.swift` for a directory to be a package root;
/// standalone `Package@swift-*.swift` files without `Package.swift` are ignored.
pub(crate) fn has_swift_manifest_in_dir(dir: &Path) -> bool {
    dir.join("Package.swift").is_file()
}

/// Best-effort single-pass check whether `dir` contains a SwiftPM manifest,
/// a real `.xcodeproj` or `.xcworkspace` directory, or an LPM Xcode wrapper.
///
/// Never propagates unreadable-directory (`PermissionDenied`), symlinked
/// `.xcodeproj`/`.xcworkspace`, or ambiguous project errors during ancestor discovery.
pub(crate) fn has_swift_project_in_dir_best_effort(dir: &Path) -> bool {
    if dir.join("Package.swift").is_file() {
        return true;
    }
    if dir
        .join(super::LPM_DEPS_REL_PATH)
        .join("Package.swift")
        .is_file()
    {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut saw_xcworkspace = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension();
        let is_xcodeproj = ext == Some(std::ffi::OsStr::new("xcodeproj"));
        let is_xcworkspace = ext == Some(std::ffi::OsStr::new("xcworkspace"));
        if !is_xcodeproj && !is_xcworkspace {
            continue;
        }
        if let Ok(meta) = path.symlink_metadata()
            && !lpm_common::is_symlink_or_junction(&meta)
            && meta.is_dir()
        {
            if is_xcodeproj {
                return true;
            }
            if path.join("contents.xcworkspacedata").is_file() {
                saw_xcworkspace = true;
            }
        }
    }
    if saw_xcworkspace {
        // Only `Ok(None)` (e.g. a package-only workspace with no `.xcodeproj`) means
        // this directory is not an Xcode project root; errors (ambiguous projects,
        // malformed XML, escaped/symlinked refs) must stop ancestor discovery here
        // so downstream discovery surfaces the real workspace error.
        return !matches!(
            crate::xcode_project::find_xcodeproj_in_directory(dir),
            Ok(None)
        );
    }
    false
}

/// Walks up from `cwd` to locate the nearest directory holding a JS manifest (`package.json`)
/// or (when `include_swift` is true) a Swift project (`Package.swift`, `.xcodeproj`, or LPM
/// Xcode wrapper).
///
/// Checks `package.json` before probing Swift markers at each directory and never propagates
/// Swift probing errors (such as unreadable ancestor directories or broken `.xcodeproj` entries).
/// When `home` is `Some`, ancestor walking stops before `home` using directory identity so
/// symlinked `HOME` paths never escape into `~/package.json`.
pub(crate) fn find_nearest_project_root_below(
    cwd: &Path,
    home: Option<&Path>,
    allow_cwd_at_home: bool,
    include_swift: bool,
) -> Option<(PathBuf, NearestProjectKind)> {
    let is_home = |directory: &Path| -> bool {
        home.is_some_and(|home_dir| {
            directory == home_dir || lpm_workspace::is_same_directory(directory, home_dir)
        })
    };
    let mut current = cwd.to_path_buf();
    let mut first = true;
    loop {
        if is_home(&current) && !(first && allow_cwd_at_home) {
            return None;
        }
        if current.join("package.json").is_file() {
            return Some((current, NearestProjectKind::JavaScript));
        }
        if include_swift && has_swift_project_in_dir_best_effort(&current) {
            return Some((current, NearestProjectKind::Swift));
        }
        first = false;
        if !current.pop() {
            return None;
        }
    }
}

/// Selects the active SwiftPM manifest in `dir` matching SwiftPM's version-specific manifest rules.
///
/// Requires a base `Package.swift` (directories containing only `Package@swift-*.swift` are not
/// valid SwiftPM packages and return `Ok(None)`). When no parseable `Package@swift-*.swift`
/// variants exist, returns `Package.swift` without invoking `resolve_tools`.
///
/// When variants exist:
/// 1. Exact filename key match in order: `Package@swift-M.m.p.swift`, `Package@swift-M.m.swift`,
///    then `Package@swift-M.swift`.
/// 2. Compatible fallback picking the single highest compatible filename suffix `<= current`,
///    failing if that candidate's declared header exceeds the active toolchain, and otherwise
///    comparing only that candidate's header against `Package.swift`'s declared header.
/// 3. Otherwise `Package.swift`.
///
/// Unparseable `Package@swift-*.swift` filenames are ignored rather than failing selection.
pub(crate) fn select_active_manifest_in_dir_with_tools(
    dir: &Path,
    mut resolve_tools: impl FnMut() -> Result<SwiftToolsVersion, LpmError>,
) -> Result<Option<PathBuf>, LpmError> {
    let entries = std::fs::read_dir(dir).map_err(|error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "failed to inspect Swift manifests in {}: {error}",
                dir.display()
            ),
        ))
    })?;
    let mut root_manifest: Option<PathBuf> = None;
    let mut variant_files: Vec<(String, PathBuf, SwiftToolsVersion, usize)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            LpmError::Io(std::io::Error::new(
                error.kind(),
                format!(
                    "failed to inspect Swift manifest entry in {}: {error}",
                    dir.display()
                ),
            ))
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if name_str == "Package.swift" {
            root_manifest = Some(path);
        } else if is_versioned_manifest_filename(name_str)
            && let Some((suffix_version, component_count)) =
                parse_versioned_manifest_suffix(name_str)
        {
            variant_files.push((name_str.to_owned(), path, suffix_version, component_count));
        }
    }

    let Some(root_path) = root_manifest else {
        return Ok(None);
    };
    super::validate_regular_single_link_file(&root_path, "Package.swift")?;

    if variant_files.is_empty() {
        return Ok(Some(root_path));
    }

    variant_files.sort_by(|left, right| left.0.cmp(&right.0));
    let current = resolve_tools()?;
    let min_supported = SwiftToolsVersion::parse("4.0.0").expect("valid minimum tools version");

    let root_content = super::read_managed_text(&root_path, "Package.swift")?;
    let root_header = parse_swift_tools_version_header(&root_content);
    let root_version = root_header.as_ref().map_or(min_supported, |(_, v)| *v);
    let root_supported = root_version >= min_supported && root_version <= current;

    let exact_names = exact_variant_filenames(current);
    let exact = exact_names.iter().find_map(|expected| {
        variant_files
            .iter()
            .find(|(name, _, _, _)| name == expected)
            .map(|(name, path, _, _)| (name.clone(), path.clone()))
    });

    // SwiftPM selects the single highest compatible filename suffix <= current,
    // then compares ONLY that candidate's declared header against `Package.swift`.
    let selected: (String, PathBuf) = if let Some(exact_match) = exact {
        exact_match
    } else {
        let best_filename_candidate = variant_files
            .into_iter()
            .filter(|(_, _, suffix_version, _)| {
                *suffix_version >= min_supported && *suffix_version <= current
            })
            .max_by(|left, right| {
                (left.2, left.3)
                    .cmp(&(right.2, right.3))
                    .then_with(|| left.0.cmp(&right.0))
            });
        match best_filename_candidate {
            Some((name, path, _, _)) => {
                let candidate_content = super::read_managed_text(&path, &name)?;
                let Some((raw, header_version)) =
                    parse_swift_tools_version_header(&candidate_content)
                else {
                    return Err(LpmError::Swift(format!(
                        "Swift manifest {name} is missing a valid `// swift-tools-version:` header; fix {name} before installing."
                    )));
                };
                if header_version > current {
                    return Err(LpmError::Swift(format!(
                        "Swift manifest {name} requires tools version {raw}, which the active Swift toolchain does not support."
                    )));
                }
                let candidate_supported = header_version >= min_supported;
                let beats_root = !root_supported || header_version > root_version;
                if candidate_supported && beats_root {
                    (name, path)
                } else {
                    ("Package.swift".to_owned(), root_path)
                }
            }
            None => ("Package.swift".to_owned(), root_path),
        }
    };

    let (selected_name, selected_path) = selected;
    let content = super::read_managed_text(&selected_path, &selected_name)?;
    if let Some((raw, header_version)) = parse_swift_tools_version_header(&content)
        && header_version > current
    {
        return Err(LpmError::Swift(format!(
            "Swift manifest {selected_name} requires tools version {raw}, which the active Swift toolchain does not support."
        )));
    }

    Ok(Some(selected_path))
}

fn exact_variant_filenames(current: SwiftToolsVersion) -> [String; 3] {
    let [major, minor, patch] = current.components();
    [
        format!("Package@swift-{major}.{minor}.{patch}.swift"),
        format!("Package@swift-{major}.{minor}.swift"),
        format!("Package@swift-{major}.swift"),
    ]
}

/// Discovers the Swift project directly inside `dir` (without walking ancestors).
pub(crate) fn discover_swift_project_in_dir(
    dir: &Path,
    resolve_tools: impl FnMut() -> Result<SwiftToolsVersion, LpmError>,
) -> Result<Option<SwiftProject>, LpmError> {
    if let Some(active_manifest) = select_active_manifest_in_dir_with_tools(dir, resolve_tools)? {
        return Ok(Some(SwiftProject::Spm {
            root: dir.to_path_buf(),
            resolved: dir.join("Package.resolved"),
            active_manifest,
        }));
    }
    if let Some(project) = crate::xcode_project::find_xcodeproj_in_directory(dir)? {
        let root = project.parent().unwrap_or(dir).to_path_buf();
        let wrapper_root = root.join(super::LPM_DEPS_REL_PATH);
        let wrapper_manifest = wrapper_root.join("Package.swift");
        return Ok(Some(SwiftProject::Xcode {
            root,
            project,
            wrapper_root,
            wrapper_manifest,
        }));
    }
    Ok(None)
}

/// Walks up from `dir` to find the nearest SwiftPM package or Xcode project,
/// caching any resolved Swift tools version in `cached_tools` so callers avoid
/// running `swift package --version` more than once.
pub(crate) fn discover_swift_project(
    dir: &Path,
    cached_tools: &mut Option<SwiftToolsVersion>,
    mut resolve_tools: impl FnMut() -> Result<SwiftToolsVersion, LpmError>,
) -> Result<Option<SwiftProject>, LpmError> {
    let mut current = dir.to_path_buf();
    loop {
        if has_swift_manifest_in_dir(&current)
            && let Some(active_manifest) =
                select_active_manifest_in_dir_with_tools(&current, || {
                    if let Some(version) = *cached_tools {
                        return Ok(version);
                    }
                    let version = resolve_tools()?;
                    *cached_tools = Some(version);
                    Ok(version)
                })?
        {
            return Ok(Some(SwiftProject::Spm {
                root: current.clone(),
                resolved: current.join("Package.resolved"),
                active_manifest,
            }));
        }
        if let Some(project) = crate::xcode_project::find_xcodeproj_in_directory(&current)? {
            let root = project.parent().unwrap_or(&current).to_path_buf();
            let wrapper_root = root.join(super::LPM_DEPS_REL_PATH);
            let wrapper_manifest = wrapper_root.join("Package.swift");
            return Ok(Some(SwiftProject::Xcode {
                root,
                project,
                wrapper_root,
                wrapper_manifest,
            }));
        }
        if !current.pop() {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tv(s: &str) -> SwiftToolsVersion {
        SwiftToolsVersion::parse(s).unwrap()
    }

    #[test]
    fn parses_swift_tools_version_headers_across_formats_including_comments_and_case() {
        assert_eq!(
            parse_swift_tools_version_header(
                "// swift-tools-version: 5.9\nimport PackageDescription"
            ),
            Some(("5.9".into(), tv("5.9")))
        );
        assert_eq!(
            parse_swift_tools_version_header("\n\u{00A0} \n\u{00A0}// Swift-Tools-Version: 5.9\n"),
            Some(("5.9".into(), tv("5.9")))
        );
        assert_eq!(
            parse_swift_tools_version_header(
                "// License: MIT\n/* Copyright (c) 2026 */\n// SWIFT-TOOLS-VERSION: 6.0\nimport PackageDescription\n"
            ),
            Some(("6.0".into(), tv("6.0")))
        );
        assert_eq!(
            parse_swift_tools_version_header(
                "import PackageDescription\n// swift-tools-version: 6.0\n"
            ),
            Some(("6.0".into(), tv("6.0")))
        );
        assert_eq!(
            parse_swift_tools_version_header(
                "// License: MIT\n// swift-tools-version: 5.9\nimport PackageDescription\n"
            ),
            None
        );
        assert_eq!(
            parse_swift_tools_version_header(
                "import PackageDescription\n// swift-tools-version: 5.9\n"
            ),
            None
        );
        assert_eq!(
            parse_swift_tools_version_header("\u{FEFF}//swift-tools-version:6.0.1; foo\n"),
            Some(("6.0.1".into(), tv("6.0.1")))
        );
        assert_eq!(
            parse_swift_tools_version_header(
                "// swift-tools-version: 5.9\rimport PackageDescription\r"
            ),
            Some(("5.9".into(), tv("5.9")))
        );
        assert_eq!(
            parse_swift_tools_version_header("// swift-tools-version: 6.1.0-beta.1\n"),
            Some(("6.1.0-beta.1".into(), tv("6.1.0")))
        );
        assert_eq!(
            parse_swift_tools_version_header("// swift-tools-version: 6.1.0+build.1\n"),
            Some(("6.1.0+build.1".into(), tv("6.1.0")))
        );
        assert_eq!(
            parse_swift_tools_version_header("// swift-tools-version: 5.9 foo\n"),
            None
        );
        assert_eq!(
            parse_swift_tools_version_header("import PackageDescription\n"),
            None
        );
    }

    #[test]
    fn selects_exact_patch_minor_major_and_compatible_fallback_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, tools: &str| {
            std::fs::write(
                dir.path().join(name),
                format!("// swift-tools-version: {tools}\nimport PackageDescription\n"),
            )
            .unwrap();
        };
        write("Package.swift", "5.9");
        write("Package@swift-6.swift", "6.0");
        write("Package@swift-6.4.swift", "6.4");
        write("Package@swift-6.4.1.swift", "6.4.1");

        let selected =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.4.1"))).unwrap();
        assert_eq!(
            selected.unwrap().file_name().unwrap(),
            "Package@swift-6.4.1.swift"
        );

        let selected =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.4.0"))).unwrap();
        assert_eq!(
            selected.unwrap().file_name().unwrap(),
            "Package@swift-6.4.swift"
        );

        let selected =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.2.0"))).unwrap();
        assert_eq!(
            selected.unwrap().file_name().unwrap(),
            "Package@swift-6.swift"
        );

        let selected =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("5.10.0"))).unwrap();
        assert_eq!(selected.unwrap().file_name().unwrap(), "Package.swift");
    }

    #[test]
    fn variant_only_directory_without_base_package_swift_is_not_an_spm_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Package@swift-6.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        assert!(!has_swift_manifest_in_dir(dir.path()));
        assert!(!has_swift_project_in_dir_best_effort(dir.path()));
        assert!(
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.4.0")))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn fallback_compares_declared_headers_and_exact_key_precedence_matches_swiftpm() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Package.swift"),
            "// swift-tools-version: 6.1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Package@swift-6.2.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Package@swift-draft.swift"),
            "// swift-tools-version: 6.4\n",
        )
        .unwrap();

        // Package.swift declares 6.1 > Package@swift-6.2.swift's header 5.9, and unparseable
        // Package@swift-draft.swift is ignored.
        let selected =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.4.4"))).unwrap();
        assert_eq!(selected.unwrap().file_name().unwrap(), "Package.swift");

        // Exact-key precedence: Package@swift-6.swift wins on 6.4.4; Package@swift-6.0.swift wins on 6.0.0.
        std::fs::write(
            dir.path().join("Package@swift-6.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Package@swift-6.0.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        let on_644 =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.4.4"))).unwrap();
        assert_eq!(
            on_644.unwrap().file_name().unwrap(),
            "Package@swift-6.swift"
        );
        let on_600 =
            select_active_manifest_in_dir_with_tools(dir.path(), || Ok(tv("6.0.0"))).unwrap();
        assert_eq!(
            on_600.unwrap().file_name().unwrap(),
            "Package@swift-6.0.swift"
        );
    }

    #[test]
    fn rejects_manifests_below_registry_tools_version_or_missing_header() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("Package.swift");
        std::fs::write(
            &old,
            "// swift-tools-version: 5.5\nimport PackageDescription\n",
        )
        .unwrap();
        let err = ensure_manifest_supports_registry(&old).unwrap_err();
        assert_eq!(err.error_code(), "swift");
        assert!(err.to_string().contains("5.7"), "{err}");

        let missing = dir.path().join("PackageNoHeader.swift");
        std::fs::write(&missing, "import PackageDescription\n").unwrap();
        let err = ensure_manifest_supports_registry(&missing).unwrap_err();
        assert_eq!(err.error_code(), "swift");
        assert!(err.to_string().contains("5.7"), "{err}");
    }

    #[test]
    fn nearest_project_root_prefers_swift_only_when_enabled_and_respects_symlinked_home() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        let swift_dir = dir.path().join("ios-kit");
        let sources = swift_dir.join("Sources/App");
        std::fs::create_dir_all(&sources).unwrap();
        std::fs::write(
            swift_dir.join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();

        let with_swift = find_nearest_project_root_below(&sources, None, true, true).unwrap();
        assert_eq!(with_swift, (swift_dir, NearestProjectKind::Swift));

        let js_only = find_nearest_project_root_below(&sources, None, true, false).unwrap();
        assert_eq!(
            js_only,
            (dir.path().to_path_buf(), NearestProjectKind::JavaScript)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_home_stops_ancestor_search_before_home_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let real_home = dir.path().join("real-home");
        let child = real_home.join("work/sub");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(real_home.join("package.json"), "{}").unwrap();
        let home_link = dir.path().join("home-link");
        std::os::unix::fs::symlink(&real_home, &home_link).unwrap();

        assert!(find_nearest_project_root_below(&child, Some(&home_link), false, true).is_none());
    }

    #[test]
    fn nearest_project_root_recognizes_xcworkspace_before_ancestor_package_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"root"}"#).unwrap();
        let ios_dir = dir.path().join("ios");
        let ws_dir = ios_dir.join("Custom.xcworkspace");
        let app_proj = ios_dir.join("App/MyApp.xcodeproj");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::create_dir_all(&app_proj).unwrap();
        std::fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            r#"<Workspace version="1.0"><FileRef location="group:App/MyApp.xcodeproj"/></Workspace>"#,
        )
        .unwrap();
        std::fs::write(app_proj.join("project.pbxproj"), "// !$*UTF8*$!\n").unwrap();

        let with_swift = find_nearest_project_root_below(&ios_dir, None, true, true).unwrap();
        assert_eq!(with_swift, (ios_dir.clone(), NearestProjectKind::Swift));

        let js_only = find_nearest_project_root_below(&ios_dir, None, true, false).unwrap();
        assert_eq!(
            js_only,
            (dir.path().to_path_buf(), NearestProjectKind::JavaScript)
        );
    }

    #[test]
    fn fallback_picks_single_highest_filename_candidate_before_comparing_header_against_base() {
        // Case 1: base 5.7, @swift-6.1 (header 6.0), @swift-6.2 (header 5.9) on 6.4.4 -> @swift-6.2
        let dir1 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir1.path().join("Package.swift"),
            "// swift-tools-version: 5.7\n",
        )
        .unwrap();
        std::fs::write(
            dir1.path().join("Package@swift-6.1.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        std::fs::write(
            dir1.path().join("Package@swift-6.2.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        let selected1 =
            select_active_manifest_in_dir_with_tools(dir1.path(), || Ok(tv("6.4.4"))).unwrap();
        assert_eq!(
            selected1.unwrap().file_name().unwrap(),
            "Package@swift-6.2.swift"
        );

        // Case 2: base 6.0, @swift-6.2 (header 5.9), @swift-6.1 (header 6.1) on 6.4.4 -> Package.swift
        let dir2 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir2.path().join("Package.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        std::fs::write(
            dir2.path().join("Package@swift-6.2.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        std::fs::write(
            dir2.path().join("Package@swift-6.1.swift"),
            "// swift-tools-version: 6.1\n",
        )
        .unwrap();
        let selected2 =
            select_active_manifest_in_dir_with_tools(dir2.path(), || Ok(tv("6.4.4"))).unwrap();
        assert_eq!(selected2.unwrap().file_name().unwrap(), "Package.swift");

        // Case 3: base 5.7, @swift-5.9 (header 5.9), @swift-6.0 (header 5.7) on 6.4.4 -> Package.swift
        let dir3 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir3.path().join("Package.swift"),
            "// swift-tools-version: 5.7\n",
        )
        .unwrap();
        std::fs::write(
            dir3.path().join("Package@swift-5.9.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        std::fs::write(
            dir3.path().join("Package@swift-6.0.swift"),
            "// swift-tools-version: 5.7\n",
        )
        .unwrap();
        let selected3 =
            select_active_manifest_in_dir_with_tools(dir3.path(), || Ok(tv("6.4.4"))).unwrap();
        assert_eq!(selected3.unwrap().file_name().unwrap(), "Package.swift");

        // Case 4: highest compatible filename variant declares header > toolchain -> explicit error,
        // NOT silent fallback to Package.swift.
        let dir4 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir4.path().join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        std::fs::write(
            dir4.path().join("Package@swift-6.2.swift"),
            "// swift-tools-version: 7.0\n",
        )
        .unwrap();
        let err = select_active_manifest_in_dir_with_tools(dir4.path(), || Ok(tv("6.4.4")))
            .expect_err("variant declaring tools version > active toolchain must fail");
        assert_eq!(err.error_code(), "swift");
        assert!(err.to_string().contains("Package@swift-6.2.swift"), "{err}");

        // Case 5: highest compatible filename variant has NO valid header -> explicit error,
        // NOT silent fallback to Package.swift.
        let dir5 = tempfile::tempdir().unwrap();
        std::fs::write(
            dir5.path().join("Package.swift"),
            "// swift-tools-version: 5.9\n",
        )
        .unwrap();
        std::fs::write(
            dir5.path().join("Package@swift-6.2.swift"),
            "import PackageDescription\n",
        )
        .unwrap();
        let err5 = select_active_manifest_in_dir_with_tools(dir5.path(), || Ok(tv("6.4.4")))
            .expect_err("headerless highest-filename variant must fail");
        assert_eq!(err5.error_code(), "swift");
        assert!(
            err5.to_string().contains("Package@swift-6.2.swift")
                && err5.to_string().contains("missing a valid"),
            "{err5}"
        );
    }

    #[test]
    fn ambiguous_xcworkspace_stops_ancestor_discovery_instead_of_climbing_to_parent() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\n",
        )
        .unwrap();
        let ios_dir = dir.path().join("ios");
        let ws_dir = ios_dir.join("Multi.xcworkspace");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::create_dir_all(ios_dir.join("A").join("A.xcodeproj")).unwrap();
        std::fs::create_dir_all(ios_dir.join("B").join("B.xcodeproj")).unwrap();
        std::fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            r#"<Workspace version="1.0"><FileRef location="group:A/A.xcodeproj"/><FileRef location="group:B/B.xcodeproj"/></Workspace>"#,
        )
        .unwrap();

        assert!(has_swift_project_in_dir_best_effort(&ios_dir));
        let discovered = find_nearest_project_root_below(&ios_dir, None, true, true).unwrap();
        assert_eq!(
            discovered,
            (ios_dir, NearestProjectKind::Swift),
            "ambiguous workspace must stop discovery at workspace dir instead of climbing to parent Package.swift"
        );
    }

    #[test]
    fn package_only_xcworkspace_does_not_shadow_parent_package_swift() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\n",
        )
        .unwrap();
        let dev_dir = dir.path().join("Dev");
        let ws_dir = dev_dir.join("Dev.xcworkspace");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::write(
            ws_dir.join("contents.xcworkspacedata"),
            r#"<Workspace version="1.0"><FileRef location="group:.."/></Workspace>"#,
        )
        .unwrap();

        assert!(!has_swift_project_in_dir_best_effort(&dev_dir));
        let discovered = find_nearest_project_root_below(&dev_dir, None, true, true).unwrap();
        assert_eq!(
            discovered,
            (dir.path().to_path_buf(), NearestProjectKind::Swift)
        );
    }
}
