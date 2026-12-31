use super::{
    hash_optional_file, hash_os_path, hash_records, host_package_state_paths,
    is_project_controlled_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_AGE: Duration = Duration::from_secs(60 * 60);
const MAX_BYTES: u64 = 256 * 1024;
const SCHEMA: u32 = 1;

#[derive(Clone)]
pub(super) struct ToolchainFingerprintCache {
    directory: PathBuf,
}

impl ToolchainFingerprintCache {
    pub(super) fn from_lpm_root(root: lpm_common::LpmRoot) -> Self {
        Self {
            directory: root.cache_metadata().join("native-toolchains/v1"),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(directory: PathBuf) -> Self {
        Self { directory }
    }

    fn entry_path(&self, base_key: &str) -> Option<PathBuf> {
        let digest = base_key.strip_prefix("sha256-")?;
        is_lower_hex_digest(digest).then(|| self.directory.join(format!("{digest}.json")))
    }
}

#[derive(Serialize, Deserialize)]
struct ToolchainFingerprintSnapshot {
    schema: u32,
    base_key: String,
    fingerprint: String,
    validation_hash: String,
    pkg_config_paths: Vec<PathBuf>,
    created_unix_seconds: u64,
    entry_hash: String,
}

pub(super) struct ComputedToolchainFingerprint {
    pub(super) fingerprint: String,
    pub(super) pkg_config_paths: Vec<PathBuf>,
}

pub(super) fn cached_toolchain_fingerprint<F>(
    cache: &ToolchainFingerprintCache,
    base_key: &str,
    environment: &super::super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    compute: &mut F,
) -> std::io::Result<String>
where
    F: FnMut() -> std::io::Result<ComputedToolchainFingerprint>,
{
    let Some(entry_path) = cache.entry_path(base_key) else {
        return Ok(compute()?.fingerprint);
    };
    if std::fs::create_dir_all(&cache.directory).is_err() {
        return Ok(compute()?.fingerprint);
    }
    let lock_path = entry_path.with_extension("lock");
    let Ok(_lock) = lpm_common::acquire_exclusive_lock(&lock_path) else {
        return Ok(compute()?.fingerprint);
    };
    if let Some(snapshot) = read_snapshot(&entry_path, base_key)
        && snapshot_paths_are_allowed(&snapshot, environment, project_dir)
        && validation_hash(environment, &snapshot.pkg_config_paths)
            .is_ok_and(|current| current == snapshot.validation_hash)
    {
        tracing::debug!(target: "lpm_cli::build_cache", "native toolchain snapshot hit");
        return Ok(snapshot.fingerprint);
    }
    tracing::debug!(target: "lpm_cli::build_cache", "native toolchain snapshot miss");
    let computed = compute()?;
    let validation_hash = validation_hash(environment, &computed.pkg_config_paths)?;
    let created_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut snapshot = ToolchainFingerprintSnapshot {
        schema: SCHEMA,
        base_key: base_key.to_owned(),
        fingerprint: computed.fingerprint.clone(),
        validation_hash,
        pkg_config_paths: computed.pkg_config_paths,
        created_unix_seconds,
        entry_hash: String::new(),
    };
    snapshot.entry_hash = entry_hash(&snapshot);
    if let Err(error) = write_snapshot(&entry_path, &snapshot) {
        tracing::debug!(
            target: "lpm_cli::build_cache",
            path = %entry_path.display(),
            "failed to persist native toolchain snapshot: {error}"
        );
    }
    Ok(computed.fingerprint)
}

fn read_snapshot(path: &Path, expected_base_key: &str) -> Option<ToolchainFingerprintSnapshot> {
    let file = std::fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if metadata.len() > MAX_BYTES {
        return None;
    }
    let snapshot: ToolchainFingerprintSnapshot = serde_json::from_reader(file).ok()?;
    if snapshot.schema != SCHEMA
        || snapshot.base_key != expected_base_key
        || !is_sha256_fingerprint(&snapshot.fingerprint)
        || !is_sha256_fingerprint(&snapshot.validation_hash)
        || snapshot.pkg_config_paths.len() > 128
        || snapshot.entry_hash != entry_hash(&snapshot)
    {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let age = now.checked_sub(snapshot.created_unix_seconds)?;
    (age <= MAX_AGE.as_secs()).then_some(snapshot)
}

fn snapshot_paths_are_allowed(
    snapshot: &ToolchainFingerprintSnapshot,
    environment: &super::super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> bool {
    let configured_paths = environment
        .iter()
        .filter(|(key, _)| {
            key.eq_ignore_ascii_case("PKG_CONFIG_PATH")
                || key.eq_ignore_ascii_case("PKG_CONFIG_LIBDIR")
        })
        .flat_map(|(_, value)| std::env::split_paths(value))
        .collect::<Vec<_>>();
    snapshot.pkg_config_paths.iter().all(|path| {
        let is_configured = configured_paths.iter().any(|configured| configured == path);
        path.is_absolute()
            && path.as_os_str().len() <= 4096
            && (is_configured
                || (path.file_name().is_some_and(|name| name == "pkgconfig")
                    && !is_project_controlled_path(path, project_dir)))
    })
}

fn entry_hash(snapshot: &ToolchainFingerprintSnapshot) -> String {
    let mut records = Vec::with_capacity(snapshot.pkg_config_paths.len() + 6);
    records.push(format!("schema\0{}", snapshot.schema));
    records.push(format!("base\0{}", snapshot.base_key));
    records.push(format!("fingerprint\0{}", snapshot.fingerprint));
    records.push(format!("validation\0{}", snapshot.validation_hash));
    records.push(format!("created\0{}", snapshot.created_unix_seconds));
    records.extend(
        snapshot
            .pkg_config_paths
            .iter()
            .map(|path| format!("pkg-config\0{}", path.display())),
    );
    hash_records(records.iter().map(String::as_bytes))
}

fn write_snapshot(path: &Path, snapshot: &ToolchainFingerprintSnapshot) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(snapshot)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    bytes.push(b'\n');
    lpm_common::write_file_atomic_with_options(
        path,
        &bytes,
        lpm_common::AtomicWriteOptions::new()
            .durability(lpm_common::atomic_write::Durability::Atomic),
    )
}

fn validation_hash(
    environment: &super::super::sandbox_env::ChildEnvironment,
    pkg_config_paths: &[PathBuf],
) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-toolchain-validation-v1\0");
    #[cfg(target_os = "linux")]
    const SYSTEM_FILES: &[&str] = &[
        "/etc/os-release",
        "/etc/ld.so.cache",
        "/etc/hostname",
        "/proc/sys/kernel/osrelease",
        "/proc/sys/kernel/version",
    ];
    #[cfg(target_os = "macos")]
    const SYSTEM_FILES: &[&str] = &[
        "/etc/hostname",
        "/System/Library/CoreServices/SystemVersion.plist",
        "/var/db/xcode_select_link",
    ];
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const SYSTEM_FILES: &[&str] = &["/etc/hostname"];
    for path in SYSTEM_FILES.iter().map(Path::new) {
        hash_path_metadata(path, &mut hasher)?;
        if path != Path::new("/var/db/xcode_select_link") {
            hash_optional_file(path, &mut hasher)?;
        }
    }
    for path in host_package_state_paths().iter().map(Path::new) {
        hash_path_metadata(path, &mut hasher)?;
    }
    #[cfg(target_os = "macos")]
    hash_developer_dir(environment, &mut hasher)?;
    for path in pkg_config_paths {
        hash_directory_entry_metadata(path, &mut hasher)?;
    }
    #[cfg(target_os = "macos")]
    const HOMEBREW_CELLARS: &[&str] = &["/opt/homebrew/Cellar", "/usr/local/Cellar"];
    #[cfg(target_os = "linux")]
    const HOMEBREW_CELLARS: &[&str] = &["/home/linuxbrew/.linuxbrew/Cellar"];
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const HOMEBREW_CELLARS: &[&str] = &[];
    for cellar in HOMEBREW_CELLARS.iter().map(Path::new) {
        hash_homebrew_metadata(cellar, &mut hasher)?;
    }
    #[cfg(target_os = "macos")]
    for receipts in [
        Path::new("/var/db/receipts"),
        Path::new("/Library/Apple/System/Library/Receipts"),
    ] {
        hash_extension_metadata(receipts, "plist", &mut hasher)?;
    }
    if let Some(home) = environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("HOME"))
        .map(|(_, value)| PathBuf::from(value))
        .or_else(dirs::home_dir)
    {
        for root in
            super::super::script_execution::node_gyp_header_candidate_roots(&home, environment)
        {
            hash_node_gyp_metadata(&root, &mut hasher)?;
        }
        hash_rustup_metadata(&home.join(".rustup"), &mut hasher)?;
    }
    Ok(format!("sha256-{}", hex::encode(hasher.finalize())))
}

/// The developer directory toolchain probes run with: the environment's
/// `DEVELOPER_DIR` when it names one, as `xcrun` takes it, else what
/// `selected` reports, which is the system's selection outside tests.
#[cfg(target_os = "macos")]
pub(super) fn probe_developer_dir(
    environment: &super::super::sandbox_env::ChildEnvironment,
    selected: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    environment
        .iter()
        .find(|(key, _)| key.as_os_str() == "DEVELOPER_DIR")
        .map(|(_, value)| Path::new(value))
        .filter(|value| !value.as_os_str().is_empty())
        .and_then(lpm_common::platform::macos_developer_dir)
        .or_else(selected)
}

#[cfg(target_os = "macos")]
fn hash_developer_dir(
    environment: &super::super::sandbox_env::ChildEnvironment,
    hasher: &mut Sha256,
) -> std::io::Result<()> {
    hasher.update(b"developer-dir-v1\0");
    let developer = probe_developer_dir(
        environment,
        lpm_common::platform::macos_selected_developer_dir,
    );
    match developer {
        Some(developer) => hash_developer_dir_identity(&developer, hasher),
        None => {
            hasher.update(b"none\x1e");
            Ok(())
        }
    }
}

/// The developer directory's metadata and, for an Xcode bundle's, the
/// bundle's and its `version.plist`'s, so replacing or updating Xcode at the
/// same path ends a snapshot even though the selection link and the
/// `/usr/bin` shims stay the same.
#[cfg(target_os = "macos")]
fn hash_developer_dir_identity(developer: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hash_path_metadata(developer, hasher)?;
    let bundle = developer.parent().and_then(Path::parent).filter(|bundle| {
        bundle
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
    });
    if let Some(bundle) = bundle {
        hash_path_metadata(bundle, hasher)?;
        hash_path_metadata(&bundle.join("Contents/version.plist"), hasher)?;
    }
    Ok(())
}

fn hash_directory_entry_metadata(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hasher.update(b"directory-entry-metadata-v1\0");
    hash_path_metadata(root, hasher)?;
    let mut entries = match std::fs::read_dir(root) {
        Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        hash_os_path(hasher, Path::new(&entry.file_name()));
        hash_path_metadata(&entry.path(), hasher)?;
    }
    Ok(())
}

fn hash_node_gyp_metadata(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hasher.update(b"node-gyp-metadata-v1\0");
    hash_path_metadata(root, hasher)?;
    let mut versions = match std::fs::read_dir(root) {
        Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    versions.sort_unstable_by_key(std::fs::DirEntry::file_name);
    let mut path_buf = PathBuf::with_capacity(root.as_os_str().len() + 64);
    for version in versions {
        if !version.file_type()?.is_dir() {
            continue;
        }
        let version_name = version.file_name();
        hash_os_path(hasher, Path::new(&version_name));
        let version_path = version.path();
        for relative in [
            "installVersion",
            "common.gypi",
            "include/node/node_version.h",
            "include/node/config.gypi",
        ] {
            path_buf.clear();
            path_buf.push(&version_path);
            path_buf.push(relative);
            hash_path_metadata(&path_buf, hasher)?;
        }
    }
    Ok(())
}

fn hash_path_metadata(path: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hash_os_path(hasher, path);
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            hash_metadata_record(hasher, &metadata);
            if metadata.file_type().is_symlink() {
                hash_os_path(hasher, &std::fs::read_link(path)?);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => hasher.update(b"absent"),
        Err(error) => return Err(error),
    }
    hasher.update(b"\x1e");
    Ok(())
}

fn hash_metadata_record(hasher: &mut Sha256, metadata: &std::fs::Metadata) {
    let file_type = metadata.file_type();
    hasher.update(if file_type.is_dir() {
        b"d".as_slice()
    } else if file_type.is_file() {
        b"f".as_slice()
    } else if file_type.is_symlink() {
        b"l".as_slice()
    } else {
        b"s".as_slice()
    });
    hasher.update(metadata.len().to_le_bytes());
    if let Ok(modified) = metadata.modified()
        && let Ok(duration) = modified.duration_since(UNIX_EPOCH)
    {
        hasher.update(duration.as_secs().to_le_bytes());
        hasher.update(duration.subsec_nanos().to_le_bytes());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(metadata.dev().to_le_bytes());
        hasher.update(metadata.ino().to_le_bytes());
        hasher.update(metadata.mode().to_le_bytes());
        hasher.update(metadata.ctime().to_le_bytes());
        hasher.update(metadata.ctime_nsec().to_le_bytes());
    }
}

fn hash_homebrew_metadata(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hash_os_path(hasher, root);
    let mut formulae = match std::fs::read_dir(root) {
        Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            hasher.update(b"absent\x1e");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    formulae.sort_unstable_by_key(std::fs::DirEntry::file_name);
    let mut receipt_path = PathBuf::with_capacity(root.as_os_str().len() + 64);
    for formula in formulae {
        if !formula.file_type()?.is_dir() {
            continue;
        }
        hash_os_path(hasher, Path::new(&formula.file_name()));
        let mut versions = std::fs::read_dir(formula.path())?.collect::<Result<Vec<_>, _>>()?;
        versions.sort_unstable_by_key(std::fs::DirEntry::file_name);
        for version in versions {
            if version.file_type()?.is_dir() {
                hash_os_path(hasher, Path::new(&version.file_name()));
                receipt_path.clear();
                receipt_path.push(version.path());
                receipt_path.push("INSTALL_RECEIPT.json");
                hash_path_metadata(&receipt_path, hasher)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn hash_extension_metadata(
    root: &Path,
    extension: &str,
    hasher: &mut Sha256,
) -> std::io::Result<()> {
    hash_os_path(hasher, root);
    let mut paths = match std::fs::read_dir(root) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|value| value == extension))
            .collect::<Vec<_>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            hasher.update(b"absent\x1e");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    paths.sort_unstable();
    for path in paths {
        hash_path_metadata(&path, hasher)?;
    }
    Ok(())
}

fn hash_rustup_metadata(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hash_path_metadata(&root.join("settings.toml"), hasher)?;
    let toolchains = root.join("toolchains");
    let mut entries = match std::fs::read_dir(&toolchains) {
        Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if !entry.file_type()?.is_dir() {
            continue;
        }
        hash_os_path(hasher, Path::new(&entry.file_name()));
        for executable in ["rustc", "cargo"] {
            hash_path_metadata(&entry.path().join("bin").join(executable), hasher)?;
        }
    }
    Ok(())
}

fn is_lower_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_sha256_fingerprint(value: &str) -> bool {
    value
        .strip_prefix("sha256-")
        .is_some_and(is_lower_hex_digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Probes use the environment's `DEVELOPER_DIR` when it names a developer
    /// directory, else the selection; with neither there is none.
    #[cfg(target_os = "macos")]
    #[test]
    fn probes_use_the_approved_developer_directory_else_the_selection() {
        let temp = tempfile::tempdir().unwrap();
        let developer = temp.path().join("Xcode-beta.app/Contents/Developer");
        std::fs::create_dir_all(&developer).unwrap();
        let developer = developer.canonicalize().unwrap();
        let selection = PathBuf::from("/Library/Developer/CommandLineTools");
        let with = |value: Option<&Path>| {
            value
                .map(|value| {
                    std::collections::HashMap::from([(
                        "DEVELOPER_DIR".into(),
                        value.as_os_str().to_owned(),
                    )])
                })
                .unwrap_or_default()
        };

        assert_eq!(
            probe_developer_dir(&with(Some(&temp.path().join("Xcode-beta.app"))), || None),
            Some(developer)
        );
        assert_eq!(
            probe_developer_dir(&with(Some(Path::new(""))), || Some(selection.clone())),
            Some(selection.clone())
        );
        assert_eq!(
            probe_developer_dir(&with(Some(&temp.path().join("missing.app"))), || {
                Some(selection.clone())
            }),
            Some(selection)
        );
        assert_eq!(probe_developer_dir(&with(None), || None), None);
    }

    /// Replacing Xcode at the same path, or updating it in place, changes
    /// what a snapshot validates, though the selection link and the
    /// `/usr/bin` shims stay the same.
    #[cfg(target_os = "macos")]
    #[test]
    fn replacing_xcode_at_the_same_path_changes_the_developer_directory_identity() {
        let temp = tempfile::tempdir().unwrap();
        let bundle = temp.path().join("Xcode.app");
        let developer = bundle.join("Contents/Developer");
        let make_bundle = || {
            std::fs::create_dir_all(&developer).unwrap();
            std::fs::write(bundle.join("Contents/version.plist"), "27B52").unwrap();
        };
        let identity = || {
            let mut hasher = Sha256::new();
            hash_developer_dir_identity(&developer, &mut hasher).unwrap();
            hasher.finalize()
        };
        make_bundle();
        let installed = identity();
        assert_eq!(identity(), installed, "the identity is stable");

        std::fs::rename(&bundle, temp.path().join("Xcode-old.app")).unwrap();
        make_bundle();
        let replaced = identity();
        assert_ne!(replaced, installed, "a bundle replaced at the same path");

        std::fs::write(bundle.join("Contents/version.plist"), "27C11").unwrap();
        assert_ne!(identity(), replaced, "a bundle updated in place");
    }

    fn environment(
        temp: &tempfile::TempDir,
    ) -> crate::commands::rebuild::sandbox_env::ChildEnvironment {
        std::collections::HashMap::from([(
            "HOME".into(),
            temp.path().join("home").into_os_string(),
        )])
    }

    #[test]
    fn unchanged_tracked_inputs_reuse_persisted_fingerprint() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let tracked = temp.path().join("pkgconfig");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&tracked).unwrap();
        std::fs::write(tracked.join("native.pc"), b"Version: 1\n").unwrap();
        let environment = environment(&temp);
        let cache_dir = temp.path().join("cache");
        let first_cache = ToolchainFingerprintCache::for_test(cache_dir.clone());
        let base_key = format!("sha256-{}", "b".repeat(64));
        let computations = Cell::new(0_u32);
        let mut compute = || {
            computations.set(computations.get() + 1);
            Ok(ComputedToolchainFingerprint {
                fingerprint: format!("sha256-{}", "1".repeat(64)),
                pkg_config_paths: vec![tracked.clone()],
            })
        };

        let first = cached_toolchain_fingerprint(
            &first_cache,
            &base_key,
            &environment,
            &project,
            &mut compute,
        )
        .unwrap();
        let second_cache = ToolchainFingerprintCache::for_test(cache_dir);
        let second = cached_toolchain_fingerprint(
            &second_cache,
            &base_key,
            &environment,
            &project,
            &mut compute,
        )
        .unwrap();

        assert_eq!(first, second);
        assert_eq!(computations.get(), 1);
    }

    #[test]
    fn changed_tracked_input_recomputes_persisted_fingerprint() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let tracked = temp.path().join("pkgconfig");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&tracked).unwrap();
        let tracked_file = tracked.join("native.pc");
        std::fs::write(&tracked_file, b"Version: 1\n").unwrap();
        let environment = environment(&temp);
        let cache = ToolchainFingerprintCache::for_test(temp.path().join("cache"));
        let base_key = format!("sha256-{}", "b".repeat(64));
        let computations = Cell::new(0_u32);
        let mut compute = || {
            let count = computations.get() + 1;
            computations.set(count);
            Ok(ComputedToolchainFingerprint {
                fingerprint: format!("sha256-{}", count.to_string().repeat(64)),
                pkg_config_paths: vec![tracked.clone()],
            })
        };

        let first =
            cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
                .unwrap();
        std::fs::write(&tracked_file, b"Version: 2 with a different size\n").unwrap();
        let second =
            cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
                .unwrap();

        assert_ne!(first, second);
        assert_eq!(computations.get(), 2);
    }

    #[test]
    fn corrupt_snapshot_is_ignored_and_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let environment = environment(&temp);
        let cache = ToolchainFingerprintCache::for_test(temp.path().join("cache"));
        let base_key = format!("sha256-{}", "b".repeat(64));
        let entry = cache.entry_path(&base_key).unwrap();
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::fs::write(&entry, b"{not valid json").unwrap();
        let computations = Cell::new(0_u32);
        let mut compute = || {
            computations.set(computations.get() + 1);
            Ok(ComputedToolchainFingerprint {
                fingerprint: format!("sha256-{}", "1".repeat(64)),
                pkg_config_paths: Vec::new(),
            })
        };

        cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
            .unwrap();

        assert_eq!(computations.get(), 1);
        assert!(read_snapshot(&entry, &base_key).is_some());
    }

    #[test]
    fn expired_snapshot_recomputes_fingerprint() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let environment = environment(&temp);
        let cache = ToolchainFingerprintCache::for_test(temp.path().join("cache"));
        let base_key = format!("sha256-{}", "b".repeat(64));
        let computations = Cell::new(0_u32);
        let mut compute = || {
            let count = computations.get() + 1;
            computations.set(count);
            Ok(ComputedToolchainFingerprint {
                fingerprint: format!("sha256-{}", count.to_string().repeat(64)),
                pkg_config_paths: Vec::new(),
            })
        };
        cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
            .unwrap();
        let entry = cache.entry_path(&base_key).unwrap();
        let mut snapshot = read_snapshot(&entry, &base_key).unwrap();
        snapshot.created_unix_seconds = 0;
        snapshot.entry_hash = entry_hash(&snapshot);
        write_snapshot(&entry, &snapshot).unwrap();

        cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
            .unwrap();

        assert_eq!(computations.get(), 2);
    }

    #[test]
    fn snapshot_rejects_unconfigured_broad_scan_root() {
        let snapshot = ToolchainFingerprintSnapshot {
            schema: SCHEMA,
            base_key: format!("sha256-{}", "b".repeat(64)),
            fingerprint: format!("sha256-{}", "1".repeat(64)),
            validation_hash: format!("sha256-{}", "2".repeat(64)),
            pkg_config_paths: vec![PathBuf::from("/")],
            created_unix_seconds: 1,
            entry_hash: String::new(),
        };

        assert!(!snapshot_paths_are_allowed(
            &snapshot,
            &std::collections::HashMap::new(),
            Path::new("/project")
        ));
    }

    #[test]
    fn changing_platform_node_gyp_headers_invalidates_persisted_toolchain_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let environment = environment(&temp);
        let cache = ToolchainFingerprintCache::for_test(temp.path().join("cache"));
        let base_key = format!("sha256-{}", "c".repeat(64));
        let home = temp.path().join("home");
        let primary_root = super::super::super::script_execution::node_gyp_header_candidate_roots(
            &home,
            &environment,
        )
        .into_iter()
        .next()
        .unwrap();
        let version_dir = primary_root.join("22.14.0");
        std::fs::create_dir_all(&version_dir).unwrap();
        std::fs::write(version_dir.join("installVersion"), "11\n").unwrap();

        let computations = Cell::new(0_u32);
        let mut compute = || {
            let count = computations.get() + 1;
            computations.set(count);
            Ok(ComputedToolchainFingerprint {
                fingerprint: format!("sha256-{}", count.to_string().repeat(64)),
                pkg_config_paths: Vec::new(),
            })
        };

        let first =
            cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
                .unwrap();
        assert_eq!(computations.get(), 1);

        // Mutating headers in the platform cache root must invalidate the
        // persisted snapshot immediately without waiting for TTL expiry.
        std::fs::write(version_dir.join("installVersion"), "11-updated\n").unwrap();
        let second =
            cached_toolchain_fingerprint(&cache, &base_key, &environment, &project, &mut compute)
                .unwrap();
        assert_ne!(first, second);
        assert_eq!(computations.get(), 2);
    }
}
