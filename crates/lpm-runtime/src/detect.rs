//! Auto-detect managed runtime version requirements from project configuration.
//!
//! Node resolution order (first match wins):
//! 1. `lpm.json` -> `runtime.node`
//! 2. `.nvmrc` file
//! 3. `.node-version` file
//! 4. None (use system Node)
//!
//! Bun is currently detected only from `lpm.json` -> `runtime.bun`.

use std::collections::HashMap;
use std::path::Path;

use lpm_common::{BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_text_file_capped};

/// Result of reading local runtime-version configuration.
pub type DetectionResult<T> = Result<T, BoundedReadError>;

/// Managed runtime kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuntimeKind {
    Node,
    Bun,
}

impl RuntimeKind {
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Bun => "bun",
        }
    }

    #[inline]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Node => "Node",
            Self::Bun => "Bun",
        }
    }

    #[inline]
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Bun => "bun",
        }
    }
}

impl std::fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for RuntimeKind {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "node" => Ok(Self::Node),
            "bun" => Ok(Self::Bun),
            _ => Err(()),
        }
    }
}

/// `devEngines.runtime[].onFail` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeOnFail {
    Ignore,
    Warn,
    Error,
    Download,
}

impl RuntimeOnFail {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Download => "download",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ignore" => Some(Self::Ignore),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "download" => Some(Self::Download),
            _ => None,
        }
    }
}

/// Detected managed runtime version requirement.
#[derive(Debug, Clone)]
pub struct DetectedRuntimeVersion {
    /// Runtime provider.
    pub runtime: RuntimeKind,
    /// The version spec (e.g., ">=22.0.0", "22", "22.5.0")
    pub spec: String,
    /// Where it was found
    pub source: VersionSource,
    /// `onFail` behavior for `devEngines.runtime` entries (`None` for legacy files).
    pub on_fail: Option<RuntimeOnFail>,
}

impl DetectedRuntimeVersion {
    /// User-facing label for the selector that chose this runtime.
    pub fn source_label(&self) -> String {
        match self.source {
            VersionSource::LpmJson => {
                format!("lpm.json > runtime.{}", self.runtime.as_str())
            }
            VersionSource::DevEnginesRuntime => {
                format!(
                    "package.json > devEngines.runtime ({})",
                    self.runtime.as_str()
                )
            }
            VersionSource::PackageJsonEngines => "package.json > engines.node".to_string(),
            _ => self.source.to_string(),
        }
    }

    /// Whether this source is allowed to select, install, or prepend a runtime.
    #[inline]
    pub fn is_runtime_selector(&self) -> bool {
        !matches!(self.source, VersionSource::PackageJsonEngines)
            && !matches!(self.on_fail, Some(RuntimeOnFail::Ignore))
    }
}

/// Backward-compatible alias for Node-only callers.
pub type DetectedNodeVersion = DetectedRuntimeVersion;

/// Where a version requirement was detected from.
#[derive(Debug, Clone)]
pub enum VersionSource {
    LpmJson,
    DevEnginesRuntime,
    /// Compatibility-only legacy variant. Detection never returns it.
    PackageJsonEngines,
    Nvmrc,
    NodeVersion,
}

impl std::fmt::Display for VersionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionSource::LpmJson => write!(f, "lpm.json"),
            VersionSource::DevEnginesRuntime => write!(f, "package.json devEngines.runtime"),
            VersionSource::PackageJsonEngines => write!(f, "package.json engines"),
            VersionSource::Nvmrc => write!(f, ".nvmrc"),
            VersionSource::NodeVersion => write!(f, ".node-version"),
        }
    }
}

/// Detect the required Node.js version for a project.
///
/// Walks through config sources in priority order and returns the first match.
/// Missing files are skipped; any other read failure stops detection.
pub fn detect_node_version(project_dir: &Path) -> DetectionResult<Option<DetectedNodeVersion>> {
    detect_node_version_inner(project_dir)
}

pub fn detect_node_version_with_lpm_json_spec(
    project_dir: &Path,
    lpm_json_spec: Option<&str>,
) -> DetectionResult<Option<DetectedNodeVersion>> {
    detect_node_version_with_preloaded(project_dir, lpm_json_spec, None)
}

/// Detect a Node.js selector from `lpm.json`, `.nvmrc`, and `.node-version`
/// without reading or parsing `package.json`. Callers that already hold a
/// parsed `PackageJson` can check `devEngines.runtime` in memory if this
/// returns `Ok(None)`.
pub fn detect_node_selector_without_package_json(
    project_dir: &Path,
) -> DetectionResult<Option<DetectedNodeVersion>> {
    if let Some(v) = detect_from_lpm_json_runtime(project_dir, RuntimeKind::Node)? {
        return Ok(Some(v));
    }
    detect_node_version_files(project_dir)
}

fn detect_node_version_with_preloaded(
    project_dir: &Path,
    lpm_json_spec: Option<&str>,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Option<DetectedNodeVersion>> {
    if let Some(spec) = lpm_json_spec {
        return Ok(Some(detected_lpm_json_runtime(RuntimeKind::Node, spec)));
    }
    if let Some(file_pin) = detect_node_version_files(project_dir)? {
        return Ok(Some(file_pin));
    }
    detect_dev_engine_download_selector(project_dir, RuntimeKind::Node, preloaded_package_json)
}

/// Detect the required Bun version for a project.
pub fn detect_bun_version(project_dir: &Path) -> DetectionResult<Option<DetectedRuntimeVersion>> {
    if let Some(v) = detect_from_lpm_json_runtime(project_dir, RuntimeKind::Bun)? {
        return Ok(Some(v));
    }
    detect_dev_engine_download_selector(project_dir, RuntimeKind::Bun, None)
}

pub fn detect_bun_version_with_lpm_json_spec(
    lpm_json_spec: Option<&str>,
) -> Option<DetectedRuntimeVersion> {
    lpm_json_spec.map(|spec| detected_lpm_json_runtime(RuntimeKind::Bun, spec))
}

/// Detect every managed runtime requirement in deterministic PATH order.
/// Missing files are skipped; any other read failure stops detection.
pub fn detect_runtime_versions(project_dir: &Path) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    detect_runtime_versions_with_preloaded(project_dir, None)
}

/// Detect every managed runtime requirement using an optional preloaded
/// `package.json` buffer so callers that already read `package.json` avoid a
/// second disk read.
pub fn detect_runtime_versions_with_preloaded(
    project_dir: &Path,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    let (node_spec, bun_spec) = read_lpm_json_runtime_specs(project_dir)?;
    detect_runtime_versions_with_lpm_json_specs_and_package_json(
        project_dir,
        node_spec.as_deref(),
        bun_spec.as_deref(),
        preloaded_package_json,
    )
}

/// Detect managed runtime requirements using `lpm.json` selectors that the caller already parsed.
pub fn detect_runtime_versions_with_lpm_json_specs(
    project_dir: &Path,
    node_spec: Option<&str>,
    bun_spec: Option<&str>,
) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    detect_runtime_versions_with_lpm_json_specs_and_package_json(
        project_dir,
        node_spec,
        bun_spec,
        None,
    )
}

pub fn detect_runtime_versions_with_lpm_json_specs_and_package_json(
    project_dir: &Path,
    node_spec: Option<&str>,
    bun_spec: Option<&str>,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    let mut node_detected =
        node_spec.map(|spec| detected_lpm_json_runtime(RuntimeKind::Node, spec));
    if node_detected.is_none() {
        node_detected = detect_node_version_files(project_dir)?;
    }
    let mut bun_detected = detect_bun_version_with_lpm_json_spec(bun_spec);

    if node_detected.is_none() || bun_detected.is_none() {
        let dev_engines = read_dev_engines_runtime_entries(project_dir, preloaded_package_json)?;
        for entry in dev_engines {
            if entry.on_fail != Some(RuntimeOnFail::Download) {
                continue;
            }
            match entry.runtime {
                RuntimeKind::Node if node_detected.is_none() => node_detected = Some(entry),
                RuntimeKind::Bun if bun_detected.is_none() => bun_detected = Some(entry),
                _ => {}
            }
            if node_detected.is_some() && bun_detected.is_some() {
                break;
            }
        }
    }

    let mut detected = Vec::with_capacity(2);
    if let Some(node) = node_detected {
        detected.push(node);
    }
    if let Some(bun) = bun_detected {
        detected.push(bun);
    }
    Ok(detected)
}

/// Detect all `devEngines.runtime` constraints declared in
/// `project_dir/package.json` in declaration order (preserving `ignore` entries
/// and array alternatives for npm-compatible `checkDevEngines` validation).
pub fn detect_dev_engine_runtime_constraints(
    project_dir: &Path,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    read_dev_engines_runtime_entries(project_dir, preloaded_package_json)
}

/// Compatibility shim for callers that already parsed `package.json`.
///
/// The `engines` map is intentionally ignored because `engines.node` is a
/// compatibility constraint, not a managed-runtime selector.
#[deprecated(note = "use detect_node_version; engines.node does not select a runtime")]
pub fn detect_node_version_with_engines(
    project_dir: &Path,
    _engines: &HashMap<String, String>,
) -> DetectionResult<Option<DetectedNodeVersion>> {
    detect_node_version(project_dir)
}

fn detect_node_version_inner(project_dir: &Path) -> DetectionResult<Option<DetectedNodeVersion>> {
    if let Some(v) = detect_from_lpm_json_runtime(project_dir, RuntimeKind::Node)? {
        return Ok(Some(v));
    }
    if let Some(v) = detect_node_version_files(project_dir)? {
        return Ok(Some(v));
    }
    detect_dev_engine_download_selector(project_dir, RuntimeKind::Node, None)
}

fn detect_node_version_files(project_dir: &Path) -> DetectionResult<Option<DetectedNodeVersion>> {
    if let Some(v) = detect_from_file(project_dir, ".nvmrc", VersionSource::Nvmrc)? {
        return Ok(Some(v));
    }

    if let Some(v) = detect_from_file(project_dir, ".node-version", VersionSource::NodeVersion)? {
        return Ok(Some(v));
    }

    Ok(None)
}

fn detected_lpm_json_runtime(runtime: RuntimeKind, spec: &str) -> DetectedRuntimeVersion {
    DetectedRuntimeVersion {
        runtime,
        spec: spec.to_string(),
        source: VersionSource::LpmJson,
        on_fail: None,
    }
}

#[derive(serde::Deserialize)]
struct PackageJsonDevEnginesProbe {
    #[serde(rename = "devEngines", default)]
    dev_engines: Option<serde_json::Value>,
}

/// Parse `devEngines.runtime` entries for supported runtimes (`node`, `bun`)
/// from raw `package.json` content without building a full DOM for unrelated fields.
pub fn parse_dev_engines_runtime_from_str(
    content: &str,
) -> Result<Vec<DetectedRuntimeVersion>, String> {
    let content = lpm_common::strip_utf8_bom_str(content);
    if !content.contains("devEngines") && !content.contains("\\u") {
        return Ok(Vec::new());
    }
    let probe: PackageJsonDevEnginesProbe = match serde_json::from_str(content) {
        Ok(probe) => probe,
        Err(_) => return Ok(Vec::new()),
    };
    let Some(dev_engines) = probe.dev_engines else {
        return Ok(Vec::new());
    };
    if dev_engines.is_null() {
        return Ok(Vec::new());
    }
    let Some(dev_obj) = dev_engines.as_object() else {
        return Err("package.json > devEngines must be an object".to_string());
    };
    let Some(runtime_val) = dev_obj.get("runtime") else {
        return Ok(Vec::new());
    };
    if runtime_val.is_null() {
        return Ok(Vec::new());
    }
    let items: &[serde_json::Value] = match runtime_val {
        serde_json::Value::Object(_) => std::slice::from_ref(runtime_val),
        serde_json::Value::Array(arr) => arr.as_slice(),
        _ => {
            return Err(
                "package.json > devEngines.runtime must be an object or array of objects"
                    .to_string(),
            );
        }
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!(
                "package.json > devEngines.runtime[{idx}] must be an object"
            ));
        };
        let Some(name) = obj
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!(
                "package.json > devEngines.runtime[{idx}].name must be a non-empty string"
            ));
        };
        let Some(runtime) = name.to_ascii_lowercase().parse::<RuntimeKind>().ok() else {
            continue;
        };
        let spec = match obj.get("version") {
            None | Some(serde_json::Value::Null) => "*".to_string(),
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(_) => {
                return Err(format!(
                    "package.json > devEngines.runtime[{idx}].version must be a non-empty string"
                ));
            }
        };
        let on_fail = match obj.get("onFail") {
            None | Some(serde_json::Value::Null) => RuntimeOnFail::Error,
            Some(serde_json::Value::String(s)) => RuntimeOnFail::parse(s.trim()).ok_or_else(|| {
                format!(
                    "package.json > devEngines.runtime[{idx}].onFail has unsupported value {s:?} (expected ignore, warn, error, or download)"
                )
            })?,
            Some(_) => {
                return Err(format!(
                    "package.json > devEngines.runtime[{idx}].onFail must be a string"
                ));
            }
        };
        out.push(DetectedRuntimeVersion {
            runtime,
            spec,
            source: VersionSource::DevEnginesRuntime,
            on_fail: Some(on_fail),
        });
    }
    Ok(out)
}

fn read_dev_engines_runtime_entries(
    project_dir: &Path,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Vec<DetectedRuntimeVersion>> {
    let owned_content;
    let content = if let Some(preloaded) = preloaded_package_json {
        preloaded
    } else {
        let path = project_dir.join("package.json");
        match read_text_file_capped(&path, CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(text) => {
                owned_content = text;
                &owned_content
            }
            Err(BoundedReadError::NotFound { .. } | BoundedReadError::TooLarge { .. }) => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        }
    };
    parse_dev_engines_runtime_from_str(content).map_err(|message| BoundedReadError::Io {
        path: project_dir.join("package.json"),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, message),
    })
}

fn detect_dev_engine_download_selector(
    project_dir: &Path,
    runtime: RuntimeKind,
    preloaded_package_json: Option<&str>,
) -> DetectionResult<Option<DetectedRuntimeVersion>> {
    let entries = read_dev_engines_runtime_entries(project_dir, preloaded_package_json)?;
    Ok(entries
        .into_iter()
        .find(|entry| entry.runtime == runtime && entry.on_fail == Some(RuntimeOnFail::Download)))
}

fn detect_from_lpm_json_runtime(
    project_dir: &Path,
    runtime: RuntimeKind,
) -> DetectionResult<Option<DetectedRuntimeVersion>> {
    let mut specs = read_lpm_json_runtime_map(project_dir)?;
    Ok(specs
        .remove(runtime.as_str())
        .map(|spec| detected_lpm_json_runtime(runtime, &spec)))
}

fn read_lpm_json_runtime_specs(
    project_dir: &Path,
) -> DetectionResult<(Option<String>, Option<String>)> {
    let mut specs = read_lpm_json_runtime_map(project_dir)?;
    Ok((specs.remove("node"), specs.remove("bun")))
}

fn read_lpm_json_runtime_map(project_dir: &Path) -> DetectionResult<HashMap<String, String>> {
    #[derive(serde::Deserialize)]
    struct RuntimeConfig {
        #[serde(default)]
        runtime: HashMap<String, String>,
    }

    let path = project_dir.join("lpm.json");
    let Some(content) = read_optional_runtime_config(&path)? else {
        return Ok(HashMap::new());
    };
    let content = lpm_common::strip_utf8_bom_str(&content);
    if !content.trim_start().starts_with('{') {
        return Err(BoundedReadError::Io {
            path,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "lpm.json must contain a JSON object",
            ),
        });
    }
    serde_json::from_str::<RuntimeConfig>(content)
        .map(|config| config.runtime)
        .map_err(|error| BoundedReadError::Io {
            path,
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })
}

/// Parse an .nvmrc or .node-version file content into a version spec.
///
/// Handles:
/// - Comments (lines starting with `#`)
/// - Empty lines
/// - `v` prefix stripping
/// - `lts/*` -> `"lts"`; named LTS selectors retain their codename
/// - Whitespace trimming
///
/// Only the first non-empty, non-comment line is used.
fn parse_version_file(content: &str) -> Option<String> {
    content
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.strip_prefix('v').unwrap_or(l))
        .map(|l| {
            if l.eq_ignore_ascii_case("lts/*") {
                "lts"
            } else if l.eq_ignore_ascii_case("node") || l.eq_ignore_ascii_case("stable") {
                "latest"
            } else {
                l
            }
        })
        .map(|l| l.to_string())
}

fn detect_from_file(
    project_dir: &Path,
    filename: &str,
    source: VersionSource,
) -> DetectionResult<Option<DetectedNodeVersion>> {
    let path = project_dir.join(filename);
    let Some(content) = read_optional_runtime_config(&path)? else {
        return Ok(None);
    };
    let Some(spec) = parse_version_file(&content) else {
        return Ok(None);
    };

    if spec.is_empty() {
        return Ok(None);
    }

    Ok(Some(DetectedRuntimeVersion {
        runtime: RuntimeKind::Node,
        spec,
        source,
        on_fail: None,
    }))
}

fn read_optional_runtime_config(path: &Path) -> DetectionResult<Option<String>> {
    match read_text_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES) {
        Ok(content) => Ok(Some(content)),
        Err(BoundedReadError::NotFound { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn malformed_runtime_maps_fail_all_detection_paths() {
        for content in [
            "{broken",
            "[]",
            "null",
            r#"{"runtime":null}"#,
            r#"{"runtime":[]}"#,
            r#"{"runtime":true}"#,
            r#"{"runtime":{"node":22}}"#,
            r#"{"runtime":{"bun":false}}"#,
            r#"{"runtime":{"deno":null}}"#,
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("lpm.json"), content).unwrap();
            fs::write(dir.path().join(".nvmrc"), "20").unwrap();
            assert!(
                detect_node_version(dir.path()).is_err(),
                "Node accepted {content}"
            );
            assert!(
                detect_bun_version(dir.path()).is_err(),
                "Bun accepted {content}"
            );
            assert!(
                detect_runtime_versions(dir.path()).is_err(),
                "combined detection accepted {content}"
            );
        }
    }

    #[test]
    fn bom_prefixed_runtime_selectors_override_version_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            "\u{feff}{\"runtime\":{\"node\":\"22\",\"bun\":\"1.3.14\",\"deno\":\"2\"}}",
        )
        .unwrap();
        fs::write(dir.path().join(".nvmrc"), "20").unwrap();
        assert_eq!(detect_node_version(dir.path()).unwrap().unwrap().spec, "22");
        assert_eq!(
            detect_bun_version(dir.path()).unwrap().unwrap().spec,
            "1.3.14"
        );
        let versions = detect_runtime_versions(dir.path()).unwrap();
        assert_eq!(
            versions.iter().map(|v| v.runtime).collect::<Vec<_>>(),
            vec![RuntimeKind::Node, RuntimeKind::Bun]
        );
    }

    #[test]
    fn detect_from_lpm_json_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime": {"node": ">=22.0.0"}}"#,
        )
        .unwrap();

        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.runtime, RuntimeKind::Node);
        assert_eq!(v.spec, ">=22.0.0");
        assert!(matches!(v.source, VersionSource::LpmJson));
    }

    #[test]
    fn preloaded_lpm_json_node_spec_avoids_rereading_the_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), b"not valid json").unwrap();

        let detected = detect_node_version_with_lpm_json_spec(dir.path(), Some(">=22 <24"))
            .unwrap()
            .unwrap();

        assert_eq!(detected.spec, ">=22 <24");
        assert!(matches!(detected.source, VersionSource::LpmJson));
    }

    #[test]
    fn preloaded_lpm_json_bun_spec_preserves_the_original_selector() {
        let detected = detect_bun_version_with_lpm_json_spec(Some(">=1.2 <2")).unwrap();

        assert_eq!(detected.spec, ">=1.2 <2");
        assert!(matches!(detected.source, VersionSource::LpmJson));
    }

    #[test]
    fn detect_bun_from_lpm_json_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime": {"bun": "1.3.14"}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"engines": {"bun": ">=1"}}"#,
        )
        .unwrap();

        let v = detect_bun_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.runtime, RuntimeKind::Bun);
        assert_eq!(v.spec, "1.3.14");
        assert!(matches!(v.source, VersionSource::LpmJson));
    }

    #[test]
    fn engines_bun_is_not_a_managed_runtime_pin() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"engines": {"bun": ">=1"}}"#,
        )
        .unwrap();

        assert!(detect_bun_version(dir.path()).unwrap().is_none());
    }

    #[test]
    fn detect_runtime_versions_returns_node_before_bun() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime": {"bun": "1.3.14", "node": "22"}}"#,
        )
        .unwrap();

        let versions = detect_runtime_versions(dir.path()).unwrap();
        let kinds: Vec<RuntimeKind> = versions.iter().map(|v| v.runtime).collect();
        assert_eq!(kinds, vec![RuntimeKind::Node, RuntimeKind::Bun]);
    }

    #[test]
    fn preloaded_runtime_specs_do_not_reread_lpm_json() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("lpm.json"), b"not valid json").unwrap();

        let versions =
            detect_runtime_versions_with_lpm_json_specs(dir.path(), Some("22"), Some("1.3.14"))
                .unwrap();

        assert_eq!(
            versions
                .iter()
                .map(|version| (version.runtime, version.spec.as_str()))
                .collect::<Vec<_>>(),
            vec![(RuntimeKind::Node, "22"), (RuntimeKind::Bun, "1.3.14")]
        );
    }

    #[test]
    fn package_json_engines_is_not_a_runtime_selector() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"engines": {"node": ">=20.0.0"}}"#,
        )
        .unwrap();

        assert!(detect_node_version(dir.path()).unwrap().is_none());
    }

    #[test]
    fn nvmrc_selects_node_when_package_json_only_constrains_compatibility() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"engines": {"node": ">=18"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join(".nvmrc"), "20.19.0\n").unwrap();

        let detected = detect_node_version(dir.path()).unwrap().unwrap();

        assert_eq!(detected.spec, "20.19.0");
        assert!(matches!(detected.source, VersionSource::Nvmrc));
    }

    #[test]
    fn detect_from_nvmrc() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "v22.5.0\n").unwrap();

        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "22.5.0"); // v prefix stripped
        assert!(matches!(v.source, VersionSource::Nvmrc));
    }

    #[test]
    fn detect_from_node_version_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".node-version"), "20.18.0\n").unwrap();

        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "20.18.0");
        assert!(matches!(v.source, VersionSource::NodeVersion));
    }

    #[test]
    fn lpm_json_has_priority_over_version_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("lpm.json"),
            r#"{"runtime": {"node": "22"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join(".nvmrc"), "18").unwrap();
        fs::write(dir.path().join(".node-version"), "16").unwrap();

        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "22");
    }

    #[test]
    fn no_version_detected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect_node_version(dir.path()).unwrap().is_none());
    }

    #[test]
    fn oversized_lpm_json_does_not_fall_back_to_nvmrc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.json");
        fs::File::create(&path)
            .unwrap()
            .set_len(CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();
        fs::write(dir.path().join(".nvmrc"), "20").unwrap();

        assert!(matches!(
            detect_node_version(dir.path()),
            Err(BoundedReadError::TooLarge { path: error_path, .. }) if error_path == path
        ));
    }

    #[test]
    fn oversized_package_json_does_not_block_nvmrc_runtime_selection() {
        let dir = tempfile::tempdir().unwrap();
        fs::File::create(dir.path().join("package.json"))
            .unwrap()
            .set_len(CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();
        fs::write(dir.path().join(".nvmrc"), "20").unwrap();

        let detected = detect_node_version(dir.path()).unwrap().unwrap();

        assert_eq!(detected.spec, "20");
        assert!(matches!(detected.source, VersionSource::Nvmrc));
    }

    #[test]
    fn oversized_nvmrc_does_not_fall_back_to_node_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".nvmrc");
        fs::File::create(&path)
            .unwrap()
            .set_len(CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();
        fs::write(dir.path().join(".node-version"), "20").unwrap();

        assert!(matches!(
            detect_node_version(dir.path()),
            Err(BoundedReadError::TooLarge { path: error_path, .. }) if error_path == path
        ));
    }

    #[test]
    fn oversized_node_version_is_not_treated_as_no_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".node-version");
        fs::File::create(&path)
            .unwrap()
            .set_len(CONFIG_FILE_SIZE_CAP_BYTES + 1)
            .unwrap();

        assert!(matches!(
            detect_node_version(dir.path()),
            Err(BoundedReadError::TooLarge { path: error_path, .. }) if error_path == path
        ));
    }

    #[test]
    fn invalid_utf8_nvmrc_does_not_fall_back_to_node_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".nvmrc");
        fs::write(&path, b"20\xff").unwrap();
        fs::write(dir.path().join(".node-version"), "20").unwrap();

        assert!(matches!(
            detect_node_version(dir.path()),
            Err(BoundedReadError::InvalidUtf8 { path: error_path, .. }) if error_path == path
        ));
    }

    #[test]
    fn dev_engines_runtime_only_selects_on_download_and_never_shadows_nvmrc() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "18").unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{
                "name": "app",
                "devEngines": {
                    "runtime": [
                        { "name": "node", "version": ">=22.0.0", "onFail": "error" },
                        { "name": "bun", "version": "^1.3.0", "onFail": "download" },
                        { "name": "node", "version": ">=16.0.0", "onFail": "ignore" }
                    ]
                }
            }"#,
        )
        .unwrap();

        // `.nvmrc` stays the Node selector; only `onFail: "download"` acts as a fallback selector.
        let detected = detect_runtime_versions(dir.path()).unwrap();
        assert_eq!(detected.len(), 2);
        assert_eq!(detected[0].runtime, RuntimeKind::Node);
        assert_eq!(detected[0].spec, "18");
        assert!(matches!(detected[0].source, VersionSource::Nvmrc));
        assert_eq!(detected[1].runtime, RuntimeKind::Bun);
        assert_eq!(detected[1].spec, "^1.3.0");
        assert!(matches!(
            detected[1].source,
            VersionSource::DevEnginesRuntime
        ));
        assert_eq!(detected[1].on_fail, Some(RuntimeOnFail::Download));

        // `detect_dev_engine_runtime_constraints` returns all entries in declaration order (including `ignore`).
        let constraints = detect_dev_engine_runtime_constraints(dir.path(), None).unwrap();
        assert_eq!(constraints.len(), 3);
        assert_eq!(constraints[0].runtime, RuntimeKind::Node);
        assert_eq!(constraints[0].on_fail, Some(RuntimeOnFail::Error));
        assert_eq!(constraints[1].runtime, RuntimeKind::Bun);
        assert_eq!(constraints[1].on_fail, Some(RuntimeOnFail::Download));
        assert_eq!(constraints[2].on_fail, Some(RuntimeOnFail::Ignore));

        // Without `.nvmrc` or `lpm.json`, `onFail: "download"` selects Node.
        fs::remove_file(dir.path().join(".nvmrc")).unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","devEngines":{"runtime":{"name":"node","version":"22","onFail":"download"}}}"#,
        )
        .unwrap();
        let fallback = detect_runtime_versions(dir.path()).unwrap();
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].spec, "22");
        assert!(matches!(
            fallback[0].source,
            VersionSource::DevEnginesRuntime
        ));
    }

    #[test]
    fn dev_engines_runtime_rejects_unknown_on_fail_value() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","devEngines":{"runtime":{"name":"node","version":"22","onFail":"bogus"}}}"#,
        )
        .unwrap();
        assert!(detect_runtime_versions(dir.path()).is_err());
    }

    // .nvmrc parsing -- comments, v prefix, lts/*
    #[test]
    fn parse_version_file_with_comments() {
        assert_eq!(parse_version_file("# comment\n22"), Some("22".into()));
    }

    #[test]
    fn parse_version_file_lts_star() {
        assert_eq!(parse_version_file("lts/*"), Some("lts".into()));
    }

    #[test]
    fn parse_version_file_lts_codename() {
        assert_eq!(parse_version_file("lts/iron"), Some("lts/iron".into()));
    }

    #[test]
    fn parse_version_file_v_prefix() {
        assert_eq!(parse_version_file("v20.5.0"), Some("20.5.0".into()));
    }

    #[test]
    fn parse_version_file_whitespace() {
        assert_eq!(parse_version_file("  22.1.0  "), Some("22.1.0".into()));
    }

    #[test]
    fn parse_version_file_multiline_with_comments() {
        assert_eq!(
            parse_version_file("# Use Node 22\n\n22.5.0\n# end"),
            Some("22.5.0".into())
        );
    }

    #[test]
    fn nvmrc_with_comments() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "# comment\n22").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "22");
    }

    #[test]
    fn nvmrc_lts_star() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "lts/*").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "lts");
    }

    #[test]
    fn nvmrc_lts_codename() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "lts/iron").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "lts/iron");
    }

    #[test]
    fn nvmrc_v_prefix() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "v20.5.0").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "20.5.0");
    }

    #[test]
    fn nvmrc_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "  22.1.0  ").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "22.1.0");
    }

    #[test]
    fn nvmrc_multiline_with_comments() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".nvmrc"), "# Use Node 22\n\n22.5.0\n# end").unwrap();
        let v = detect_node_version(dir.path()).unwrap().unwrap();
        assert_eq!(v.spec, "22.5.0");
    }

    #[test]
    fn nvmrc_node_and_stable_aliases_map_to_latest() {
        for alias in ["node", "NODE", "stable", "Stable"] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(".nvmrc"), alias).unwrap();
            let v = detect_node_version(dir.path()).unwrap().unwrap();
            assert_eq!(v.spec, "latest", "alias {alias} must map to latest");
        }
    }
}
