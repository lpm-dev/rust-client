use crate::commands::publish_common;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

pub(crate) fn normalize_manifest_bin_field(pkg_json: &mut serde_json::Value) -> bool {
    let Some(root) = pkg_json.as_object_mut() else {
        return false;
    };
    match root.get("bin").cloned() {
        Some(serde_json::Value::String(raw)) => match lpm_workspace::normalize_bin_path(&raw) {
            Some(path) if path != raw => {
                root.insert("bin".to_string(), serde_json::Value::String(path));
                true
            }
            Some(_) => false,
            None => {
                root.remove("bin");
                true
            }
        },
        Some(serde_json::Value::Object(entries)) => {
            let mut raw_entries: Vec<(String, String)> = entries
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
            raw_entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            let mut resolved: std::collections::BTreeMap<String, (bool, String)> =
                std::collections::BTreeMap::new();
            for (raw_key, raw_path) in raw_entries {
                if let Some(path) = lpm_workspace::normalize_bin_path(&raw_path) {
                    let cmd = lpm_workspace::normalize_bin_command_name(&raw_key).to_string();
                    let is_exact = cmd == raw_key;
                    match resolved.get(&cmd) {
                        Some((existing_exact, _)) if *existing_exact && !is_exact => {}
                        _ => {
                            resolved.insert(cmd, (is_exact, path));
                        }
                    }
                }
            }
            if resolved.is_empty() {
                root.remove("bin");
                true
            } else {
                let mut normalized = serde_json::Map::new();
                for (cmd, (_, path)) in resolved {
                    normalized.insert(cmd, serde_json::Value::String(path));
                }
                let changed =
                    root.get("bin") != Some(&serde_json::Value::Object(normalized.clone()));
                if changed {
                    root.insert("bin".to_string(), serde_json::Value::Object(normalized));
                }
                changed
            }
        }
        _ => false,
    }
}

pub(crate) fn build_publish_version_data(
    pkg_json: &serde_json::Value,
    name: &str,
    version: &str,
    readme: Option<&str>,
    tarball_hashes: &publish_common::TarballHashes,
    tarball_files: &[publish_common::TarballFile],
) -> serde_json::Value {
    let mut version_data = pkg_json.clone();
    normalize_version_data_bins(&mut version_data, name, tarball_files);
    version_data["_id"] = serde_json::json!(format!("{name}@{version}"));
    if let Some(readme_text) = readme {
        version_data["readme"] = serde_json::json!(readme_text);
    }
    version_data["dist"] = serde_json::json!({
        "shasum": tarball_hashes.shasum,
        "integrity": tarball_hashes.integrity,
    });
    version_data
}

fn normalize_version_data_bins(
    version_data: &mut serde_json::Value,
    package_name: &str,
    tarball_files: &[publish_common::TarballFile],
) {
    let Some(root) = version_data.as_object_mut() else {
        return;
    };
    match root.get("bin").cloned() {
        Some(serde_json::Value::String(raw)) => {
            if let Some(path) = lpm_workspace::normalize_bin_path(&raw) {
                let cmd = lpm_workspace::normalize_bin_command_name(package_name).to_string();
                let mut map = serde_json::Map::new();
                map.insert(cmd, serde_json::Value::String(path));
                root.insert("bin".to_string(), serde_json::Value::Object(map));
            } else {
                root.remove("bin");
            }
        }
        Some(serde_json::Value::Object(entries)) => {
            let mut raw_entries: Vec<(String, String)> = entries
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect();
            raw_entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            let mut resolved: std::collections::BTreeMap<String, (bool, String)> =
                std::collections::BTreeMap::new();
            for (raw_key, raw_path) in raw_entries {
                if let Some(path) = lpm_workspace::normalize_bin_path(&raw_path) {
                    let cmd = lpm_workspace::normalize_bin_command_name(&raw_key).to_string();
                    let is_exact = cmd == raw_key;
                    match resolved.get(&cmd) {
                        Some((existing_exact, _)) if *existing_exact && !is_exact => {}
                        _ => {
                            resolved.insert(cmd, (is_exact, path));
                        }
                    }
                }
            }
            if resolved.is_empty() {
                root.remove("bin");
            } else {
                let mut normalized = serde_json::Map::new();
                for (cmd, (_, path)) in resolved {
                    normalized.insert(cmd, serde_json::Value::String(path));
                }
                root.insert("bin".to_string(), serde_json::Value::Object(normalized));
            }
        }
        None => {
            if let Some(dir_bin) = root
                .get("directories")
                .and_then(|d| d.get("bin"))
                .and_then(serde_json::Value::as_str)
                && let Some(prefix) = lpm_workspace::normalize_bin_path(dir_bin)
            {
                let mut discovered = serde_json::Map::new();
                let expected_prefix = format!("{prefix}/");
                for file in tarball_files {
                    if let Some(cmd) = file.path.strip_prefix(&expected_prefix)
                        && !cmd.contains('/')
                        && !cmd.starts_with('.')
                        && lpm_common::validate_portable_command_name(cmd).is_ok()
                    {
                        discovered.insert(
                            cmd.to_string(),
                            serde_json::Value::String(file.path.clone()),
                        );
                    }
                }
                if !discovered.is_empty() {
                    root.insert("bin".to_string(), serde_json::Value::Object(discovered));
                }
            }
        }
        _ => {}
    }
}

/// Extract SHA-512 hex from an integrity string (strip "sha512-" prefix and decode base64).
pub(super) fn integrity_to_sha512_hex(integrity: &str) -> String {
    let b64 = integrity.strip_prefix("sha512-").unwrap_or(integrity);
    let bytes = BASE64.decode(b64).unwrap_or_default();
    hex::encode(&bytes)
}
