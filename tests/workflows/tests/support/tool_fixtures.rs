use crate::support::TempProject;
use sha2::Digest;
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn bundled_plugin_version(name: &str) -> &'static str {
    lpm_plugin::registry::get_plugin(name)
        .unwrap_or_else(|| panic!("unknown bundled plugin: {name}"))
        .latest_version
}

pub fn bundled_engine_version(name: &str) -> &'static str {
    lpm_plugin::get_engine(name)
        .unwrap_or_else(|| panic!("unknown bundled engine: {name}"))
        .latest_version
}

pub fn next_patch_version(version: &str) -> String {
    let mut parts = version.split('.');
    let major = parts
        .next()
        .unwrap_or_else(|| panic!("invalid semver version: {version}"));
    let minor = parts
        .next()
        .unwrap_or_else(|| panic!("invalid semver version: {version}"));
    let patch_raw = parts
        .next()
        .unwrap_or_else(|| panic!("invalid semver version: {version}"));
    let patch: u64 = patch_raw
        .split(['-', '+'])
        .next()
        .unwrap_or(patch_raw)
        .parse()
        .unwrap_or_else(|e| panic!("invalid patch in {version}: {e}"));
    format!("{major}.{minor}.{}", patch + 1)
}

pub fn current_tool_platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-x64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "arm") => "linux-arm",
        ("linux", "aarch64") => "linux-arm64",
        ("windows", "x86_64") => "win-x64",
        ("windows", "aarch64") => "win-arm64",
        other => panic!("unsupported test platform: {other:?}"),
    }
}

pub fn bundled_engine_sidecar_packages(
    engine_name: &str,
    platform: &str,
) -> Vec<serde_json::Value> {
    let asset = lpm_plugin::bundled_engine_asset(engine_name, platform).unwrap_or_else(|| {
        panic!("missing bundled asset for engine {engine_name} on platform {platform}")
    });
    asset
        .packages
        .iter()
        .enumerate()
        .map(|(index, pkg)| {
            serde_json::json!({
                "install_subdir": pkg.install_subdir,
                "tarball_url": pkg.tarball_url,
                "tarball_integrity": pkg.tarball_integrity,
                "tarball_sha256": format!("test-sha256-{index}"),
            })
        })
        .collect()
}

pub fn normalize_rel_path(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn hash_directory_tree_for_test(root: &Path) -> String {
    fn collect_files(root: &Path, current: &Path, rel_files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(current).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let file_type = entry.file_type().unwrap();
            if file_type.is_dir() {
                collect_files(root, &path, rel_files);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                if rel.as_path() == Path::new(".lpm-engine.json") {
                    continue;
                }
                rel_files.push(rel);
            }
        }
    }

    let mut rel_files = Vec::new();
    collect_files(root, root, &mut rel_files);
    rel_files.sort();

    let mut hasher = sha2::Sha256::new();
    for rel in rel_files {
        hasher.update(normalize_rel_path(&rel).as_bytes());
        hasher.update([0]);
        let mut file = std::fs::File::open(root.join(&rel)).unwrap();
        let mut buf = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buf).unwrap();
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        hasher.update([0]);
    }

    hex::encode(hasher.finalize())
}

pub fn seed_fake_tsgo_engine(project: &TempProject, entry_script: &str) {
    let platform = current_tool_platform();
    let version = bundled_engine_version("tsgo");
    let asset = lpm_plugin::bundled_engine_asset("tsgo", platform)
        .unwrap_or_else(|| panic!("unsupported tsgo test platform: {platform}"));
    let engine_dir = project
        .home()
        .join(".lpm")
        .join("engines")
        .join("tsgo")
        .join(version)
        .join(platform);
    let entry_path = engine_dir.join(asset.entry_rel_path);
    let lib_dts_path = engine_dir.join("lib/lib.d.ts");

    std::fs::create_dir_all(entry_path.parent().unwrap()).unwrap();
    std::fs::write(&entry_path, entry_script).unwrap();
    std::fs::write(&lib_dts_path, b"declare const x: string;\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&entry_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&entry_path, perms).unwrap();
    }

    let layout_sha256 = hash_directory_tree_for_test(&engine_dir);
    let sidecar = serde_json::json!({
        "schema_version": 2,
        "engine_name": "tsgo",
        "version": version,
        "platform": platform,
        "entry_rel_path": asset.entry_rel_path,
        "packages": bundled_engine_sidecar_packages("tsgo", platform),
        "layout_sha256": layout_sha256,
        "verified_at_unix": 0,
    });
    std::fs::write(
        engine_dir.join(".lpm-engine.json"),
        serde_json::to_vec_pretty(&sidecar).unwrap(),
    )
    .unwrap();
}

pub fn seed_fake_tsgolint_engine(project: &TempProject, entry_script: &str) -> PathBuf {
    let platform = current_tool_platform();
    let version = bundled_engine_version("tsgolint");
    let asset = lpm_plugin::bundled_engine_asset("tsgolint", platform)
        .unwrap_or_else(|| panic!("unsupported tsgolint test platform: {platform}"));
    let engine_dir = project
        .home()
        .join(".lpm")
        .join("engines")
        .join("tsgolint")
        .join(version)
        .join(platform);
    let entry_path = engine_dir.join(asset.entry_rel_path);

    std::fs::create_dir_all(entry_path.parent().unwrap()).unwrap();
    std::fs::write(&entry_path, entry_script).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&entry_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&entry_path, perms).unwrap();
    }

    let layout_sha256 = hash_directory_tree_for_test(&engine_dir);
    let sidecar = serde_json::json!({
        "schema_version": 2,
        "engine_name": "tsgolint",
        "version": version,
        "platform": platform,
        "entry_rel_path": asset.entry_rel_path,
        "packages": bundled_engine_sidecar_packages("tsgolint", platform),
        "layout_sha256": layout_sha256,
        "verified_at_unix": 0,
    });
    std::fs::write(
        engine_dir.join(".lpm-engine.json"),
        serde_json::to_vec_pretty(&sidecar).unwrap(),
    )
    .unwrap();
    entry_path
}
