//! Auto-detection of the source package manager from lockfile presence.
//!
//! Scans the project directory for known lockfiles, determines the package
//! manager kind and lockfile format version. When multiple lockfiles exist,
//! the most recently modified one wins.

use crate::{DetectedLockfile, DetectedSource, SourceKind};
use lpm_common::LpmError;
use std::path::{Path, PathBuf};

/// Lockfile candidates in priority order (used when mtimes are equal).
const LOCKFILE_CANDIDATES: &[(&str, SourceKind)] = &[
    ("bun.lockb", SourceKind::Bun),
    ("bun.lock", SourceKind::Bun),
    ("pnpm-lock.yaml", SourceKind::Pnpm),
    ("yarn.lock", SourceKind::Yarn),
    ("npm-shrinkwrap.json", SourceKind::Npm),
    ("package-lock.json", SourceKind::Npm),
];

/// Detect which package manager lockfile exists in `project_dir`.
///
/// - If multiple lockfiles exist, the most recently modified one is chosen.
/// - Warns about other lockfiles via `tracing::warn!`.
/// - Errors if no lockfile is found.
pub fn detect_source(project_dir: &Path) -> Result<DetectedSource, LpmError> {
    let selected = detect_lockfile(project_dir)?.ok_or_else(no_lockfile_error)?;
    let version = detect_version(&selected.path, selected.kind)?;

    Ok(DetectedSource {
        kind: selected.kind,
        path: selected.path,
        version,
    })
}

/// Select a foreign lockfile without reading or decoding its contents.
///
/// Returns `Ok(None)` when the directory contains no candidate. Metadata
/// failures for a present candidate are returned to the caller.
pub fn detect_lockfile(project_dir: &Path) -> Result<Option<DetectedLockfile>, LpmError> {
    Ok(detect_lockfile_with_mtime(project_dir)?.map(|(detected, _)| detected))
}

/// Select a foreign lockfile along with its effective modification timestamp.
pub fn detect_lockfile_with_mtime(
    project_dir: &Path,
) -> Result<Option<(DetectedLockfile, std::time::SystemTime)>, LpmError> {
    let mut found: Vec<(PathBuf, SourceKind, std::time::SystemTime)> = Vec::new();

    for &(filename, kind) in LOCKFILE_CANDIDATES {
        let path = project_dir.join(filename);
        let metadata = match path.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(LpmError::Io(error)),
        };
        if metadata.is_file() {
            let mtime = metadata.modified().map_err(LpmError::Io)?;
            found.push((path, kind, mtime));
        }
    }

    if found.is_empty() {
        return Ok(None);
    }

    // npm always prefers `npm-shrinkwrap.json` over `package-lock.json`
    // regardless of timestamps; lift shrinkwrap's effective mtime to at least
    // `package-lock.json`'s so `sort_by_key` keeps a strict total order.
    let package_lock_mtime = found
        .iter()
        .find(|(path, _, _)| path.file_name().and_then(|n| n.to_str()) == Some("package-lock.json"))
        .map(|(_, _, mtime)| *mtime);
    if let Some(pkg_mtime) = package_lock_mtime
        && let Some((_, _, shrinkwrap_mtime)) = found.iter_mut().find(|(path, _, _)| {
            path.file_name().and_then(|n| n.to_str()) == Some("npm-shrinkwrap.json")
        })
        && pkg_mtime > *shrinkwrap_mtime
    {
        *shrinkwrap_mtime = pkg_mtime;
    }

    // Sort by mtime descending (most recent first). On ties, the earlier
    // position in LOCKFILE_CANDIDATES wins because sort is stable and we
    // iterate candidates in priority order.
    found.sort_by_key(|candidate| std::cmp::Reverse(candidate.2));

    let (chosen_path, chosen_kind, chosen_mtime) = &found[0];

    // Warn about other lockfiles
    for (path, kind, _) in &found[1..] {
        tracing::warn!(
            "found additional lockfile {} ({}); using {} instead",
            path.display(),
            kind,
            chosen_path.display()
        );
    }

    Ok(Some((
        DetectedLockfile {
            kind: *chosen_kind,
            path: chosen_path.clone(),
        },
        *chosen_mtime,
    )))
}

fn no_lockfile_error() -> LpmError {
    LpmError::NotFound(
        "no lockfile found. Expected one of: npm-shrinkwrap.json, package-lock.json, yarn.lock, \
         pnpm-lock.yaml, bun.lockb, bun.lock"
            .to_string(),
    )
}

/// Detect the lockfile format version for the given lockfile.
fn detect_version(path: &Path, kind: SourceKind) -> Result<u32, LpmError> {
    match kind {
        SourceKind::Npm => detect_npm_version(path),
        SourceKind::Yarn => detect_yarn_version(path),
        SourceKind::Pnpm => detect_pnpm_version(path),
        SourceKind::Bun => Ok(detect_bun_version(path)),
    }
}

pub(crate) fn snapshot_version(
    content: &str,
    path: &Path,
    kind: SourceKind,
) -> Result<u32, LpmError> {
    match kind {
        SourceKind::Npm => npm_version_from_snapshot(content),
        SourceKind::Yarn => Ok(yarn_version_from_snapshot(content)),
        SourceKind::Pnpm => Ok(pnpm_version_from_snapshot(content)),
        SourceKind::Bun => Ok(detect_bun_version(path)),
    }
}

/// npm: parse `lockfileVersion` from JSON without building a full lockfile DOM.
fn detect_npm_version(path: &Path) -> Result<u32, LpmError> {
    let content = crate::read_lockfile_snapshot(path)?;
    npm_version_from_snapshot(&content)
}

fn npm_version_from_snapshot(content: &str) -> Result<u32, LpmError> {
    #[derive(serde::Deserialize)]
    struct NpmLockfileHeader {
        #[serde(rename = "lockfileVersion")]
        lockfile_version: Option<serde_json::Value>,
    }

    let header: NpmLockfileHeader = serde_json::from_str(content)?;
    crate::npm::lockfile_version_from_field_pub(header.lockfile_version.as_ref())
}

/// yarn: check for `# yarn lockfile v1` or Berry's `__metadata` block.
/// Yarn v1 uses a custom format; Yarn Berry (v2+) uses YAML.
fn detect_yarn_version(path: &Path) -> Result<u32, LpmError> {
    let content = crate::read_lockfile_snapshot(path)?;
    Ok(yarn_version_from_snapshot(&content))
}

fn yarn_version_from_snapshot(content: &str) -> u32 {
    // Yarn Berry (v2+) lockfiles start with __metadata and contain a "cacheKey"
    if content.contains("__metadata:") {
        // Try to extract the version from __metadata
        for line in content.lines().take(20) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("version:") {
                let ver_str = rest.trim().trim_matches('"');
                if let Ok(v) = ver_str.parse::<u32>() {
                    return v;
                }
            }
        }
        return 2;
    }

    // Classic yarn v1: look for the header comment
    if content.contains("# yarn lockfile v1") {
        return 1;
    }

    // Default to v1 if we can't determine
    1
}

/// pnpm: parse `lockfileVersion` from the first few lines of YAML.
fn detect_pnpm_version(path: &Path) -> Result<u32, LpmError> {
    let content = crate::read_lockfile_snapshot(path)?;
    Ok(pnpm_version_from_snapshot(&content))
}

fn parse_pnpm_major_version(ver_str: &str) -> Option<u32> {
    let ver_str = ver_str.trim().trim_matches('\'').trim_matches('"');
    if let Some(dot_pos) = ver_str.find('.')
        && let Ok(major) = ver_str[..dot_pos].parse::<u32>()
    {
        return Some(major);
    }
    if let Ok(v) = ver_str.parse::<u32>() {
        return Some(v);
    }
    if let Ok(v) = ver_str.parse::<f64>()
        && v.is_finite()
        && v >= 0.0
    {
        return Some(v as u32);
    }
    None
}

fn pnpm_version_from_snapshot(content: &str) -> u32 {
    if content.trim_start().starts_with('{') {
        #[derive(serde::Deserialize)]
        struct PnpmJsonHeader {
            #[serde(rename = "lockfileVersion")]
            lockfile_version: Option<serde_json::Value>,
        }
        if let Ok(header) = serde_json::from_str::<PnpmJsonHeader>(content)
            && let Some(value) = header.lockfile_version
        {
            let parsed = match value {
                serde_json::Value::String(s) => parse_pnpm_major_version(&s),
                serde_json::Value::Number(n) => {
                    n.as_u64().and_then(|v| u32::try_from(v).ok()).or_else(|| {
                        n.as_f64()
                            .filter(|v| v.is_finite() && *v >= 0.0)
                            .map(|v| v as u32)
                    })
                }
                _ => None,
            };
            if let Some(major) = parsed {
                return major;
            }
        }
    }

    let mut found = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("lockfileVersion:")
            && let Some(major) = parse_pnpm_major_version(rest)
        {
            found = Some(major);
        }
    }
    if let Some(major) = found {
        return major;
    }

    5 // Default to v5 if unparseable
}

/// bun: version is determined by the extension.
/// `.lockb` = binary format (pre-1.2), `.lock` = JSON format (1.2+).
fn detect_bun_version(path: &Path) -> u32 {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "lockb" => 0, // Binary format
        "lock" => 1,  // JSON text format
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn detect_npm() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion": 3}"#,
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Npm);
        assert_eq!(result.version, 3);
    }

    #[test]
    fn detect_yarn() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("yarn.lock"), "# yarn lockfile v1\n\n").unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Yarn);
        assert_eq!(result.version, 1);
    }

    #[test]
    fn detect_yarn_berry() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("yarn.lock"),
            "__metadata:\n  version: 8\n  cacheKey: 10\n",
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Yarn);
        assert_eq!(result.version, 8);
    }

    #[test]
    fn detect_pnpm() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\n",
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Pnpm);
        assert_eq!(result.version, 9);
    }

    #[test]
    fn detect_bun_lockb() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("bun.lockb"), b"\x00\x01\x02").unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Bun);
        assert_eq!(result.version, 0);
    }

    #[test]
    fn detect_bun_lock_json() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("bun.lock"),
            r#"{"lockfileVersion": 0, "packages": {}}"#,
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Bun);
        assert_eq!(result.version, 1);
    }

    #[test]
    fn prefer_most_recent() {
        let dir = tempfile::tempdir().unwrap();

        // Write npm lockfile first
        let npm_path = dir.path().join("package-lock.json");
        fs::write(&npm_path, r#"{"lockfileVersion": 3}"#).unwrap();

        // Ensure yarn.lock has a later mtime by sleeping briefly
        // and then writing it
        std::thread::sleep(std::time::Duration::from_millis(50));
        let yarn_path = dir.path().join("yarn.lock");
        fs::write(&yarn_path, "# yarn lockfile v1\n\n").unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Yarn);
    }

    #[test]
    fn no_lockfile_error() {
        let dir = tempfile::tempdir().unwrap();
        let result = detect_source(dir.path());
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("no lockfile found"));
    }

    #[test]
    fn source_kind_display() {
        assert_eq!(format!("{}", SourceKind::Npm), "npm");
        assert_eq!(format!("{}", SourceKind::Yarn), "yarn");
        assert_eq!(format!("{}", SourceKind::Pnpm), "pnpm");
        assert_eq!(format!("{}", SourceKind::Bun), "bun");
    }

    #[test]
    fn detect_pnpm_v5_float() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("pnpm-lock.yaml"), "lockfileVersion: 5.4\n").unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Pnpm);
        assert_eq!(result.version, 5);
    }

    #[test]
    fn detect_npm_rejects_missing_lockfile_version() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{"name": "old-project"}"#,
        )
        .unwrap();

        let error = detect_source(dir.path()).unwrap_err();
        assert!(error.to_string().contains("missing lockfileVersion"));
    }

    #[test]
    fn detect_pnpm_v13_yaml_and_json() {
        let yaml_dir = tempfile::tempdir().unwrap();
        fs::write(
            yaml_dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: '13.0'\n",
        )
        .unwrap();
        let yaml_res = detect_source(yaml_dir.path()).unwrap();
        assert_eq!(yaml_res.kind, SourceKind::Pnpm);
        assert_eq!(yaml_res.version, 13);

        let json_dir = tempfile::tempdir().unwrap();
        fs::write(
            json_dir.path().join("pnpm-lock.yaml"),
            r#"{"lockfileVersion": "13.0", "projects": {}}"#,
        )
        .unwrap();
        let json_res = detect_source(json_dir.path()).unwrap();
        assert_eq!(json_res.kind, SourceKind::Pnpm);
        assert_eq!(json_res.version, 13);
    }

    #[test]
    fn detect_npm_v4() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion": 4}"#,
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Npm);
        assert_eq!(result.version, 4);
    }

    #[test]
    fn detect_npm_shrinkwrap_ahead_of_package_lock() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("npm-shrinkwrap.json"),
            r#"{"lockfileVersion": 3}"#,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion": 3}"#,
        )
        .unwrap();

        let result = detect_source(dir.path()).unwrap();
        assert_eq!(result.kind, SourceKind::Npm);
        assert_eq!(
            result.path.file_name().and_then(|n| n.to_str()),
            Some("npm-shrinkwrap.json")
        );

        let empty_dir = tempfile::tempdir().unwrap();
        let msg = detect_source(empty_dir.path()).unwrap_err().to_string();
        assert!(msg.contains("npm-shrinkwrap.json"), "{msg}");
    }
}
