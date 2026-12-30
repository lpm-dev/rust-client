use self::toolchain_snapshot::{
    ComputedToolchainFingerprint, ToolchainFingerprintCache, cached_toolchain_fingerprint,
};
use super::lifecycle_tools::LifecycleTools;
use super::script_execution::build_lifecycle_environment;
use super::scripts::ScriptablePackage;
use crate::capability::CapabilitySet;
use lpm_sandbox::{SandboxMode, SandboxOptions, SandboxPosture};
use lpm_security::EXECUTED_INSTALL_PHASES;
use lpm_store::v2::{
    BuildCacheKey, BuildKeyInputs, BuildPlatformFingerprint, BuildRuntimeFingerprint,
    BuildSandboxFingerprint, BuildScriptFingerprint, PlatformTuple,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

mod toolchain_snapshot;

const TOOLCHAIN_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const TOOLCHAIN_PROBE_OUTPUT_LIMIT: usize = 64 * 1024;
const TOOLCHAIN_PROBE_CONCURRENCY: usize = 8;
const RUNTIME_ONLY_TOOLCHAIN_FINGERPRINT: &str = "runtime-and-dependency-graph-v2";

const TOOLCHAIN_PROBES: &[(&str, &[&str])] = &[
    ("python3", &["--version"]),
    ("make", &["--version"]),
    ("cc", &["--version"]),
    ("cc", &["-print-sysroot"]),
    ("cc", &["-print-search-dirs"]),
    ("c++", &["--version"]),
    ("c++", &["-print-sysroot"]),
    ("c++", &["-print-search-dirs"]),
    ("clang", &["--version"]),
    ("ld", &["-v"]),
    #[cfg(target_os = "macos")]
    ("xcrun", &["--show-sdk-path"]),
    #[cfg(target_os = "macos")]
    ("xcrun", &["--show-sdk-version"]),
    ("rustc", &["-vV"]),
    ("cargo", &["-V"]),
    ("cmake", &["--version"]),
    ("ninja", &["--version"]),
    ("pkg-config", &["--version"]),
    ("pkg-config", &["--variable=pc_path", "pkg-config"]),
    ("pkg-config", &["--list-all"]),
    #[cfg(target_os = "linux")]
    (
        "dpkg-query",
        &["-W", "-f=${Package}\t${Version}\t${Architecture}\\n"],
    ),
    #[cfg(target_os = "linux")]
    (
        "rpm",
        &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\\n"],
    ),
    #[cfg(target_os = "linux")]
    ("pacman", &["-Q"]),
    #[cfg(target_os = "linux")]
    ("apk", &["info", "-vv"]),
    #[cfg(target_os = "macos")]
    ("pkgutil", &["--pkgs"]),
    #[cfg(target_os = "macos")]
    ("xcodebuild", &["-version"]),
    ("uname", &["-a"]),
    #[cfg(target_os = "macos")]
    ("sw_vers", &[]),
    #[cfg(target_os = "linux")]
    ("ldd", &["--version"]),
];

pub(super) struct BuildCacheScratch {
    path: PathBuf,
}

impl BuildCacheScratch {
    fn path_for(package_dir: &Path, graph_key_digest: &str) -> std::io::Result<PathBuf> {
        let node_modules_dir = package_dir
            .ancestors()
            .find(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|name| name == "node_modules")
            })
            .ok_or_else(|| std::io::Error::other("package is not inside a node_modules tree"))?;
        let link_dir = node_modules_dir
            .parent()
            .ok_or_else(|| std::io::Error::other("package has no virtual-store link parent"))?;
        let metadata = lpm_store::v2::LinkMeta::read_from(link_dir)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        if metadata.graph_key_digest_hex != graph_key_digest {
            return Err(std::io::Error::other(
                "package graph identity does not match its virtual-store link sidecar",
            ));
        }
        if node_modules_dir.join(&metadata.name) != package_dir {
            return Err(std::io::Error::other(
                "package path does not match its virtual-store link sidecar",
            ));
        }
        Ok(link_dir.join(".lpm-build-tmp"))
    }

    pub(super) fn create(package_dir: &Path, graph_key_digest: &str) -> std::io::Result<Self> {
        let path = Self::path_for(package_dir, graph_key_digest)?;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && !lpm_common::is_symlink_or_junction(&metadata) => {
                std::fs::remove_dir_all(&path)?;
            }
            Ok(_) => std::fs::remove_file(&path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::fs::create_dir(&path)?;
        Ok(Self { path })
    }

    #[inline]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BuildCacheScratch {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.path) {
            tracing::debug!(
                "failed to remove build-cache scratch directory at {}: {error}",
                self.path.display()
            );
        }
    }
}

fn format_patch_row_for_version(
    selector: &str,
    patch: &lpm_lockfile::LockfilePatch,
    version: Option<&str>,
) -> String {
    if let Some(version) = version {
        let orig = patch
            .original_integrity
            .as_deref()
            .or_else(|| {
                patch
                    .applied
                    .get(version)
                    .map(|entry| entry.original_integrity.as_str())
            })
            .unwrap_or("");
        return format!(
            "patch\0{selector}\0{}\0{}\0{orig}",
            patch.path, patch.sha256
        );
    }
    let mut row = format!(
        "patch\0{selector}\0{}\0{}\0{}",
        patch.path,
        patch.sha256,
        patch.original_integrity.as_deref().unwrap_or("")
    );
    for (applied_ver, entry) in &patch.applied {
        row.push_str("\0applied\0");
        row.push_str(applied_ver);
        row.push('\0');
        row.push_str(&entry.original_integrity);
    }
    row
}

struct ClosurePackageNode {
    name: String,
    version: String,
    integrity: Option<String>,
    source: Option<String>,
    dependencies: Vec<String>,
    alias_dependencies: Vec<[String; 2]>,
    peers: Vec<String>,
    canonical_row: OnceLock<String>,
    patch_row: Option<String>,
    instance_edges: Vec<lpm_common::PackageInstanceId>,
    legacy_edges: Vec<(String, String)>,
}

impl ClosurePackageNode {
    fn canonical_row(&self) -> &str {
        self.canonical_row.get_or_init(|| {
            let mut out = String::with_capacity(
                self.name.len()
                    + self.version.len()
                    + self.integrity.as_ref().map_or(0, String::len)
                    + self.source.as_ref().map_or(0, String::len)
                    + 64,
            );
            out.push_str("package\0");
            out.push_str(&self.name);
            out.push('\0');
            out.push_str(&self.version);
            out.push('\0');
            if let Some(integrity) = self.integrity.as_deref() {
                out.push_str(integrity);
            }
            out.push('\0');
            if let Some(source) = self.source.as_deref() {
                out.push_str(source);
            }
            out.push_str("\0deps\0");
            for (idx, dep) in self.dependencies.iter().enumerate() {
                if idx > 0 {
                    out.push('\0');
                }
                out.push_str(dep);
            }
            out.push_str("\0aliases\0");
            for (idx, [local, target]) in self.alias_dependencies.iter().enumerate() {
                if idx > 0 {
                    out.push('\0');
                }
                out.push_str(local);
                out.push('\0');
                out.push_str(target);
            }
            out.push_str("\0peers\0");
            for (idx, peer) in self.peers.iter().enumerate() {
                if idx > 0 {
                    out.push('\0');
                }
                out.push_str(peer);
            }
            out
        })
    }
}

struct LockfileClosureIndex {
    nodes: Vec<ClosurePackageNode>,
    by_instance: HashMap<lpm_common::PackageInstanceId, usize>,
    by_legacy_coords: HashMap<String, Vec<(String, usize)>>,
    patches: HashMap<String, String>,
    root_aliases: Vec<(String, String)>,
    fallback_full_graph_hash: OnceLock<String>,
}

impl LockfileClosureIndex {
    fn from_lockfile(lockfile: &lpm_lockfile::Lockfile) -> Self {
        let mut nodes = Vec::with_capacity(lockfile.packages.len());
        let mut by_instance = HashMap::with_capacity(lockfile.packages.len());
        let mut by_legacy_coords: HashMap<String, Vec<(String, usize)>> = HashMap::new();

        let parsed_patches: Vec<(
            String,
            crate::patch_engine::ParsedPatchKey,
            &lpm_lockfile::LockfilePatch,
        )> = lockfile
            .patches
            .iter()
            .filter_map(|(k, v)| {
                crate::patch_engine::parse_persisted_patch_key(k)
                    .ok()
                    .map(|parsed| (k.clone(), parsed, v))
            })
            .collect();
        let patch_index = crate::patch_engine::PatchIndex::build(&parsed_patches);

        for package in &lockfile.packages {
            let instance_edges = package
                .dependency_targets
                .values()
                .chain(package.peer_targets.values())
                .copied()
                .collect::<Vec<_>>();
            let legacy_edges = if package.instance_id.is_none() {
                package
                    .dependencies
                    .iter()
                    .chain(&package.peers)
                    .filter_map(|edge| {
                        let (local_name, version) = edge.rsplit_once('@')?;
                        let target_name = package
                            .alias_dependencies
                            .iter()
                            .find(|alias| alias[0] == local_name)
                            .map_or(local_name, |alias| alias[1].as_str());
                        Some((target_name.to_owned(), version.to_owned()))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };

            let index = nodes.len();
            if let Some(instance_id) = package.instance_id {
                by_instance.insert(instance_id, index);
            } else {
                by_legacy_coords
                    .entry(package.name.clone())
                    .or_default()
                    .push((package.version.clone(), index));
            }
            let patch_row = if patch_index.is_empty() {
                None
            } else {
                let matches = patch_index.all_matching(&package.name, &package.version);
                if matches.is_empty() {
                    None
                } else {
                    let combined = matches
                        .into_iter()
                        .map(|(selector, _, patch)| {
                            format_patch_row_for_version(selector, patch, Some(&package.version))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    Some(combined)
                }
            };
            let mut dependencies = package.dependencies.clone();
            dependencies.sort_unstable();
            let mut alias_dependencies = package.alias_dependencies.clone();
            alias_dependencies.sort_unstable();
            let mut peers = package.peers.clone();
            peers.sort_unstable();
            nodes.push(ClosurePackageNode {
                name: package.name.clone(),
                version: package.version.clone(),
                integrity: package.integrity.clone(),
                source: package.source.clone(),
                dependencies,
                alias_dependencies,
                peers,
                canonical_row: OnceLock::new(),
                patch_row,
                instance_edges,
                legacy_edges,
            });
        }

        let patches = lockfile
            .patches
            .iter()
            .map(|(selector, patch)| {
                (
                    selector.clone(),
                    format_patch_row_for_version(selector, patch, None),
                )
            })
            .collect();

        let root_aliases = lockfile
            .root_aliases
            .iter()
            .map(|(local, target)| (local.clone(), target.clone()))
            .collect();

        Self {
            nodes,
            by_instance,
            by_legacy_coords,
            patches,
            root_aliases,
            fallback_full_graph_hash: OnceLock::new(),
        }
    }

    fn fallback_full_graph_hash(&self) -> &str {
        self.fallback_full_graph_hash.get_or_init(|| {
            let mut rows = Vec::with_capacity(
                self.nodes.len() + self.patches.len() + self.root_aliases.len() + 1,
            );
            rows.push(std::borrow::Cow::Borrowed("graph-schema\0v2"));
            for node in &self.nodes {
                rows.push(std::borrow::Cow::Borrowed(node.canonical_row()));
            }
            for patch_row in self.patches.values() {
                rows.push(std::borrow::Cow::Borrowed(patch_row.as_str()));
            }
            for (local, target) in &self.root_aliases {
                rows.push(std::borrow::Cow::Owned(format!(
                    "root-alias\0{local}\0{target}"
                )));
            }
            rows.sort_unstable();
            hash_records(rows.iter().map(|row| row.as_bytes()))
        })
    }

    fn legacy_indices<'a>(
        &'a self,
        name: &str,
        version: &'a str,
    ) -> impl Iterator<Item = usize> + 'a {
        self.by_legacy_coords
            .get(name)
            .into_iter()
            .flat_map(move |entries| {
                entries
                    .iter()
                    .filter(move |(candidate_version, _)| candidate_version == version)
                    .map(|&(_, index)| index)
            })
    }

    fn hash_for_package(&self, package: &ScriptablePackage) -> String {
        let mut stack = Vec::new();
        if let Some(instance_id) = package.instance_id
            && let Some(&index) = self.by_instance.get(&instance_id)
        {
            stack.push(index);
        } else {
            let indices = self
                .legacy_indices(&package.name, &package.version)
                .collect::<Vec<_>>();
            if !indices.is_empty() {
                let matched = indices
                    .iter()
                    .copied()
                    .filter(|&index| self.nodes[index].integrity == package.integrity)
                    .collect::<Vec<_>>();
                if matched.is_empty() {
                    stack.extend(indices);
                } else {
                    stack.extend(matched);
                }
            }
        }

        if stack.is_empty() {
            return self.fallback_full_graph_hash().to_owned();
        }

        let mut visited = HashSet::new();
        let mut rows = Vec::new();
        let mut included_patches = HashSet::new();
        while let Some(index) = stack.pop() {
            if !visited.insert(index) {
                continue;
            }
            let node = &self.nodes[index];
            rows.push(node.canonical_row());
            if let Some(patch_row) = node.patch_row.as_deref()
                && included_patches.insert(patch_row)
            {
                rows.push(patch_row);
            }
            if !node.instance_edges.is_empty() {
                for target_id in &node.instance_edges {
                    if let Some(&target_index) = self.by_instance.get(target_id) {
                        stack.push(target_index);
                    }
                }
            } else {
                for (edge_name, edge_version) in &node.legacy_edges {
                    stack.extend(self.legacy_indices(edge_name, edge_version));
                }
            }
        }

        rows.push("closure-schema\0v1");
        rows.sort_unstable();
        hash_records(rows.iter().map(|row| row.as_bytes()))
    }
}

pub(super) struct BuildCacheInvocation {
    dependency_closure_index: LockfileClosureIndex,
    platform: BuildPlatformFingerprint,
    runtime: BuildRuntimeFingerprint,
    sandbox: BuildSandboxFingerprint,
    environment: super::sandbox_env::ChildEnvironment,
    trusted_toolchain_environment: super::sandbox_env::ChildEnvironment,
    project_dir: PathBuf,
    toolchain_cache: Option<ToolchainFingerprintCache>,
    native_toolchain_hash: OnceLock<Option<String>>,
    dependency_input_hashes: Mutex<HashMap<PathBuf, Arc<Mutex<Option<String>>>>>,
}

impl BuildCacheInvocation {
    pub(super) fn runtime_version(&self) -> &str {
        &self.runtime.version
    }

    pub(super) fn invalidate_directories(&self, directories: impl IntoIterator<Item = PathBuf>) {
        let mut cache = self
            .dependency_input_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for directory in directories {
            cache.remove(&directory);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare(
        lockfile: &lpm_lockfile::Lockfile,
        environment: &super::sandbox_env::ChildEnvironment,
        project_dir: &Path,
        sandbox_mode: SandboxMode,
        posture: &SandboxPosture,
        sandbox_options: &SandboxOptions,
        extra_write_dirs: &[PathBuf],
        extra_read_paths: &[PathBuf],
        capabilities: &CapabilitySet,
    ) -> Option<Self> {
        if !CACHES_NATIVE_BUILDS {
            debug_bypass("native builds are cached on macOS and Linux only");
            return None;
        }
        if sandbox_mode != SandboxMode::Enforce {
            debug_bypass("sandbox is not enforcing");
            return None;
        }
        if !matches!(posture, SandboxPosture::Strict) || !sandbox_options.deny_outbound_network {
            debug_bypass("outbound network denial is not effective");
            return None;
        }
        if !extra_write_dirs.is_empty() || !extra_read_paths.is_empty() {
            debug_bypass("project widened sandbox paths");
            return None;
        }
        if !capabilities.is_at_baseline() {
            debug_bypass("project widened lifecycle capabilities");
            return None;
        }
        let trusted_toolchain_environment = trusted_toolchain_environment(environment, project_dir);
        let lpm_root = lpm_common::LpmRoot::from_env().ok();
        let runtime_cache_dir = lpm_root
            .as_ref()
            .map(|root| root.cache_metadata().join("native-runtimes/v1"));
        let Some(probed) = detect_node_runtime(
            &trusted_toolchain_environment,
            project_dir,
            runtime_cache_dir.as_deref(),
        ) else {
            debug_bypass("Node runtime fingerprint unavailable");
            return None;
        };
        let ProbedNodeRuntime {
            mut runtime,
            mut platform,
        } = probed;
        apply_abi_target_env_overrides(environment, &mut runtime, &mut platform);
        Some(Self {
            dependency_closure_index: LockfileClosureIndex::from_lockfile(lockfile),
            platform,
            runtime,
            sandbox: BuildSandboxFingerprint {
                mode: "enforce".into(),
                posture: "strict".into(),
                network_denied: true,
                environment_scrubbed: true,
                allowed_inputs_hash: hash_allowed_inputs(capabilities),
            },
            environment: environment.clone(),
            trusted_toolchain_environment,
            project_dir: project_dir.to_path_buf(),
            toolchain_cache: lpm_root.map(ToolchainFingerprintCache::from_lpm_root),
            native_toolchain_hash: OnceLock::new(),
            dependency_input_hashes: Mutex::new(HashMap::new()),
        })
    }
}

fn debug_bypass(reason: &str) {
    tracing::debug!(target: "lpm_cli::build_cache", "bypass: {reason}");
}

pub(super) fn is_cacheable_native_build(package: &ScriptablePackage) -> bool {
    native_build_kind(&package.name, &package.scripts).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeBuildKind {
    RuntimeOnly,
    NativeToolchain,
}

/// The systems whose native builds are recognized, and so cached.
const CACHES_NATIVE_BUILDS: bool = cfg!(any(target_os = "macos", target_os = "linux"));

fn native_build_kind(name: &str, scripts: &HashMap<String, String>) -> Option<NativeBuildKind> {
    if !CACHES_NATIVE_BUILDS {
        return None;
    }
    let mut kind = None;
    for command in scripts.values() {
        for segment in shell_command_segments(command)? {
            let Some(segment_kind) = native_segment_kind(name, &segment) else {
                continue;
            };
            if segment_kind == NativeBuildKind::NativeToolchain {
                return Some(segment_kind);
            }
            kind = Some(segment_kind);
        }
    }
    kind
}

fn native_segment_kind(package_name: &str, words: &[String]) -> Option<NativeBuildKind> {
    let command_index = words
        .iter()
        .position(|word| !is_environment_assignment(word))?;
    let executable = Path::new(&words[command_index])
        .file_name()
        .and_then(|name| name.to_str())?;
    let arguments = &words[command_index + 1..];
    match executable {
        "node-gyp"
        | "node-gyp-build"
        | "node-gyp-build-optional-packages"
        | "prebuild-install"
        | "electron-rebuild"
        | "cmake-js" => Some(NativeBuildKind::NativeToolchain),
        "node" if package_name == "esbuild" => arguments
            .first()
            .and_then(|argument| Path::new(argument).file_name())
            .and_then(|name| name.to_str())
            .filter(|name| *name == "install.js")
            .map(|_| NativeBuildKind::RuntimeOnly),
        "node" if package_name == "sharp" => arguments
            .first()
            .filter(|argument| {
                let normalized = argument.replace('\\', "/");
                normalized == "install/check" || normalized.starts_with("install/")
            })
            .map(|_| NativeBuildKind::NativeToolchain),
        _ => None,
    }
}

fn is_environment_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
        })
}

fn shell_command_segments(command: &str) -> Option<Vec<Vec<String>>> {
    let normalized = normalize_shell_structure(command);
    let words = shlex::split(&normalized)?;
    let mut segments = Vec::new();
    let mut current = Vec::new();
    for word in words {
        if matches!(word.as_str(), "&&" | "||" | ";" | "|" | "&" | "(" | ")") {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
        } else {
            current.push(word);
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    Some(segments)
}

fn normalize_shell_structure(command: &str) -> String {
    let mut normalized = String::with_capacity(command.len() * 2);
    let mut chars = command.chars().peekable();
    let mut single_quoted = false;
    let mut double_quoted = false;
    let mut word_boundary = true;
    while let Some(character) = chars.next() {
        if character == '\\' && !single_quoted {
            normalized.push(character);
            if let Some(escaped) = chars.next() {
                normalized.push(escaped);
            }
            word_boundary = false;
            continue;
        }
        if character == '\'' && !double_quoted {
            single_quoted = !single_quoted;
            normalized.push(character);
            word_boundary = false;
            continue;
        }
        if character == '"' && !single_quoted {
            double_quoted = !double_quoted;
            normalized.push(character);
            word_boundary = false;
            continue;
        }
        if !single_quoted && !double_quoted && character == '#' && word_boundary {
            while chars.next().is_some_and(|next| next != '\n') {}
            normalized.push_str(" ; ");
            word_boundary = true;
            continue;
        }
        if !single_quoted && !double_quoted {
            match character {
                '\n' | ';' | '(' | ')' => {
                    normalized.push(' ');
                    normalized.push(if character == '\n' { ';' } else { character });
                    normalized.push(' ');
                    word_boundary = true;
                    continue;
                }
                '|' | '&' => {
                    normalized.push(' ');
                    normalized.push(character);
                    if chars.peek().copied() == Some(character) {
                        normalized.push(chars.next().expect("peeked shell operator"));
                    }
                    normalized.push(' ');
                    word_boundary = true;
                    continue;
                }
                _ => {}
            }
        }
        normalized.push(character);
        word_boundary = character.is_whitespace();
    }
    normalized
}

/// Posture-independent Node ABI and architecture context recorded in v2
/// `.lpm-built` markers so switching Node versions or CPU architectures
/// invalidates stale native addon builds under every sandbox posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RuntimeAbiContext {
    pub(super) node_abi: String,
    pub(super) arch: String,
}

/// Probe the effective Node ABI (`process.versions.modules`) and architecture
/// (`process.arch`, honoring ABI target env overrides) from `environment`.
/// Reuses the persistent runtime probe cache under `cache_metadata/native-runtimes/v1`.
pub(super) fn compute_runtime_abi_context(
    environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> Option<RuntimeAbiContext> {
    let trusted_env = trusted_toolchain_environment(environment, project_dir);
    let runtime_cache_dir = lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.cache_metadata().join("native-runtimes/v1"));
    let probed = detect_node_runtime(&trusted_env, project_dir, runtime_cache_dir.as_deref())?;
    let ProbedNodeRuntime {
        mut runtime,
        mut platform,
    } = probed;
    apply_abi_target_env_overrides(environment, &mut runtime, &mut platform);
    let node_abi = if runtime.runtime == "node" {
        runtime.modules_abi
    } else {
        format!("{}:{}", runtime.runtime, runtime.modules_abi)
    };
    if node_abi.is_empty() || platform.architecture.is_empty() {
        return None;
    }
    Some(RuntimeAbiContext {
        node_abi,
        arch: platform.architecture,
    })
}

/// Probe the effective Node ABI context for `project_dir` using its resolved
/// managed runtime hint (if installed) plus the same sanitized environment
/// rules (including approved `lpm.scripts.passEnv` ABI overrides such as
/// `npm_config_runtime` / `ELECTRON_VERSION`, while excluding unapproved
/// ambient overrides) used during rebuild.
pub(super) fn compute_runtime_abi_context_for_project(
    project_dir: &Path,
) -> Option<RuntimeAbiContext> {
    let hint = crate::run_runtime::resolve_managed_runtimes_for_rebuild(project_dir)
        .unwrap_or(lpm_runner::bin_path::ManagedRuntimeHint::Absent);
    let path = lpm_runner::bin_path::build_path_with_bins_bounded(project_dir, project_dir, &hint)
        .ok()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();
    let approved_pass_env =
        crate::capability::CapabilitySet::from_project(&project_dir.join("package.json"))
            .map(|caps| caps.pass_env)
            .unwrap_or_default();
    let mut env = super::sandbox_env::build_env_with_approved_names_report(&approved_pass_env)
        .map_or_else(
            |_| super::sandbox_env::build_sanitized_env(),
            |(env, _)| env,
        );
    env.retain(|key, _| !key.eq_ignore_ascii_case("PATH"));
    env.insert(
        std::ffi::OsString::from("PATH"),
        std::ffi::OsString::from(path),
    );
    compute_runtime_abi_context(&env, project_dir)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct NativeOutputStamp {
    pub(super) rel_path: String,
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct BuildMarkerV2 {
    pub(super) v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) script_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) node_abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) arch: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) native_outputs: Vec<NativeOutputStamp>,
}

const MAX_BUILD_MARKER_BYTES: u64 = 64 * 1024;
const MAX_NATIVE_OUTPUT_SCAN_DEPTH: usize = 8;
const MAX_NATIVE_OUTPUT_STAMPS: usize = 128;

fn is_safe_relative_output_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\0')
    {
        return false;
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => has_normal = true,
            std::path::Component::CurDir
            | std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return false,
        }
    }
    has_normal
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn file_mtime_ns(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos().min(u64::MAX as u128) as u64)
}

/// Short-circuiting existence check for any compiled `*.node` native addon
/// binary under `pkg_dir` (excluding nested `node_modules` and symlinks).
/// Returns `true` on the first match without opening or hashing any file.
pub(super) fn has_any_native_output(pkg_dir: &Path) -> bool {
    has_any_native_output_recursive(pkg_dir, 0)
}

fn has_any_native_output_recursive(dir: &Path, depth: usize) -> bool {
    if depth > MAX_NATIVE_OUTPUT_SCAN_DEPTH {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "node_modules" || name == ".git" {
            continue;
        }
        let path = entry.path();
        #[cfg(not(windows))]
        let (is_dir, is_file) = {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            (ft.is_dir(), ft.is_file())
        };
        #[cfg(windows)]
        let (is_dir, is_file) = {
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if lpm_common::is_symlink_or_junction(&meta) {
                continue;
            }
            (meta.is_dir(), meta.is_file())
        };
        if is_dir {
            if has_any_native_output_recursive(&path, depth + 1) {
                return true;
            }
        } else if is_file
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("node"))
        {
            return true;
        }
    }
    false
}

/// Scan `pkg_dir` (excluding nested `node_modules` and symlinks) for compiled
/// `*.node` native addon binaries and return deterministic stamps.
pub(super) fn collect_native_outputs(pkg_dir: &Path) -> Vec<NativeOutputStamp> {
    let mut outputs = Vec::new();
    collect_native_outputs_recursive(pkg_dir, pkg_dir, 0, &mut outputs);
    outputs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    outputs
}

fn collect_native_outputs_recursive(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<NativeOutputStamp>,
) {
    if depth > MAX_NATIVE_OUTPUT_SCAN_DEPTH || out.len() >= MAX_NATIVE_OUTPUT_STAMPS {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_NATIVE_OUTPUT_STAMPS {
            break;
        }
        let name = entry.file_name();
        if name == "node_modules" || name == ".git" {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if lpm_common::is_symlink_or_junction(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_native_outputs_recursive(root, &path, depth + 1, out);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("node"))
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_path = rel.to_string_lossy().replace('\\', "/");
            if is_safe_relative_output_path(&rel_path) {
                out.push(NativeOutputStamp {
                    rel_path,
                    size: meta.len(),
                    mtime_ns: file_mtime_ns(&meta),
                    sha256: sha256_file_hex(&path),
                });
            }
        }
    }
}

fn native_outputs_match_disk(pkg_dir: &Path, outputs: &[NativeOutputStamp]) -> bool {
    for stamp in outputs {
        if !is_safe_relative_output_path(&stamp.rel_path) {
            return false;
        }
        // Reject symlinks at EVERY path component (including intermediate
        // directories such as `build/Release/mod.node` where `build` is a
        // symlink) so a symlink swap cannot bypass output verification.
        let rel = Path::new(&stamp.rel_path);
        let mut current = pkg_dir.to_path_buf();
        let mut components = rel.components().peekable();
        let mut leaf_meta = None;
        while let Some(comp) = components.next() {
            current.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&current) else {
                return false;
            };
            if lpm_common::is_symlink_or_junction(&meta) {
                return false;
            }
            if components.peek().is_some() {
                if !meta.is_dir() {
                    return false;
                }
            } else {
                if !meta.is_file() {
                    return false;
                }
                leaf_meta = Some(meta);
            }
        }
        let Some(meta) = leaf_meta else {
            return false;
        };
        if meta.len() != stamp.size {
            return false;
        }
        if file_mtime_ns(&meta) == stamp.mtime_ns {
            continue;
        }
        // Filesystem or archive mtime truncation can shift nanoseconds without
        // modifying content; fall back to content SHA-256 when available.
        let Some(expected_sha) = stamp.sha256.as_deref() else {
            return false;
        };
        if sha256_file_hex(&current).as_deref() != Some(expected_sha) {
            return false;
        }
    }
    true
}

pub(super) fn marker_matches_scripts(
    key: Option<&str>,
    name: &str,
    scripts: &HashMap<String, String>,
    script_hash: Option<&str>,
) -> bool {
    match key {
        Some(key) if key.starts_with("sha256-") => Some(key) == script_hash,
        Some(key) if key.len() == 64 => native_build_kind(name, scripts).is_some(),
        _ => false,
    }
}

pub(super) fn marker_matches_current_build<'a>(
    state: &BuildMarkerState,
    pkg_dir: &Path,
    name: &str,
    scripts: &HashMap<String, String>,
    script_hash: Option<&str>,
    runtime_abi: impl FnOnce() -> Option<&'a RuntimeAbiContext>,
) -> bool {
    let BuildMarkerState::Present { key, v2 } = state else {
        return false;
    };
    if let Some(meta) = v2 {
        let script_ok = if let Some(strict_key) = meta.key.as_deref() {
            marker_matches_scripts(Some(strict_key), name, scripts, script_hash)
                && (meta.script_hash.is_none() || meta.script_hash.as_deref() == script_hash)
        } else {
            meta.script_hash.is_some() && meta.script_hash.as_deref() == script_hash
        };
        if !script_ok {
            return false;
        }
        if !native_outputs_match_disk(pkg_dir, &meta.native_outputs) {
            return false;
        }
        // Only native packages (compiled `.node` addons recorded at build time,
        // `binding.gyp`, or recognized native build scripts) invalidate when
        // Node ABI/arch changes; pure-JS postinstall scripts remain valid
        // across Node versions without rescanning the entire package tree.
        let abi_sensitive = !meta.native_outputs.is_empty()
            || native_build_kind(name, scripts).is_some()
            || pkg_dir.join("binding.gyp").exists();
        if abi_sensitive
            && let Some(current) = runtime_abi()
            && (meta.node_abi.as_deref() != Some(current.node_abi.as_str())
                || meta.arch.as_deref() != Some(current.arch.as_str()))
        {
            return false;
        }
        return true;
    }

    // Legacy v1 marker fallback.
    if !marker_matches_scripts(key.as_deref(), name, scripts, script_hash) {
        return false;
    }
    // If a legacy v1 script-hash marker sits on a native addon directory
    // containing `.node` outputs, require a rebuild once so we record the
    // active Node ABI and detect future Node version switches.
    if key.as_deref().is_some_and(|k| k.starts_with("sha256-"))
        && has_any_native_output(pkg_dir)
        && runtime_abi().is_some()
    {
        return false;
    }
    true
}

pub(super) fn marker_requires_key_validation(package: &ScriptablePackage) -> bool {
    package.build_marker_key.is_some() && is_cacheable_native_build(package)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum BuildMarkerState {
    Absent,
    Present {
        key: Option<String>,
        v2: Option<BuildMarkerV2>,
    },
}

fn is_valid_lowercase_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_valid_marker_key_or_hash(s: &str) -> bool {
    let digest = s.strip_prefix("sha256-").unwrap_or(s);
    is_valid_lowercase_sha256_hex(digest)
}

pub(super) fn read_build_marker(
    marker_path: &Path,
) -> Result<BuildMarkerState, lpm_common::LpmError> {
    let content =
        match lpm_common::read_text_file_capped_nofollow(marker_path, MAX_BUILD_MARKER_BYTES) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                return Ok(BuildMarkerState::Absent);
            }
            Err(error) => {
                return Err(lpm_common::LpmError::Store(format!(
                    "invalid build marker {}: {error}",
                    marker_path.display()
                )));
            }
        };
    if content.is_empty() {
        return Ok(BuildMarkerState::Present {
            key: None,
            v2: None,
        });
    }
    if content.starts_with('{') {
        let parsed: BuildMarkerV2 = serde_json::from_str(&content).map_err(|error| {
            lpm_common::LpmError::Store(format!(
                "invalid v2 build marker {}: {error}",
                marker_path.display()
            ))
        })?;
        if parsed.v != 2 {
            return Err(lpm_common::LpmError::Store(format!(
                "unsupported build marker version {} in {}",
                parsed.v,
                marker_path.display()
            )));
        }
        if let Some(ref k) = parsed.key
            && !is_valid_marker_key_or_hash(k)
        {
            return Err(lpm_common::LpmError::Store(format!(
                "invalid key in build marker {}",
                marker_path.display()
            )));
        }
        if let Some(ref h) = parsed.script_hash
            && !is_valid_marker_key_or_hash(h)
        {
            return Err(lpm_common::LpmError::Store(format!(
                "invalid script_hash in build marker {}",
                marker_path.display()
            )));
        }
        if parsed.native_outputs.len() > MAX_NATIVE_OUTPUT_STAMPS {
            return Err(lpm_common::LpmError::Store(format!(
                "too many native output stamps ({} > {MAX_NATIVE_OUTPUT_STAMPS}) in build marker {}",
                parsed.native_outputs.len(),
                marker_path.display()
            )));
        }
        for stamp in &parsed.native_outputs {
            if !is_safe_relative_output_path(&stamp.rel_path) {
                return Err(lpm_common::LpmError::Store(format!(
                    "unsafe native output path {:?} in build marker {}",
                    stamp.rel_path,
                    marker_path.display()
                )));
            }
            if let Some(ref sha) = stamp.sha256
                && !is_valid_lowercase_sha256_hex(sha)
            {
                return Err(lpm_common::LpmError::Store(format!(
                    "invalid native output sha256 in build marker {}",
                    marker_path.display()
                )));
            }
        }
        let key = parsed.key.clone().or_else(|| parsed.script_hash.clone());
        return Ok(BuildMarkerState::Present {
            key,
            v2: Some(parsed),
        });
    }
    if is_valid_marker_key_or_hash(&content) {
        return Ok(BuildMarkerState::Present {
            key: Some(content),
            v2: None,
        });
    }
    Err(lpm_common::LpmError::Store(format!(
        "invalid build marker {}: expected an empty marker, a lowercase SHA-256 key, a sha256- script hash, or a v2 JSON marker",
        marker_path.display()
    )))
}

pub(super) fn write_build_marker_v2(
    marker_path: &Path,
    strict_key: Option<&str>,
    script_hash: Option<&str>,
    runtime_abi: Option<&RuntimeAbiContext>,
    native_outputs: &[NativeOutputStamp],
) -> std::io::Result<()> {
    let safe_outputs: Vec<NativeOutputStamp> = native_outputs
        .iter()
        .filter(|stamp| is_safe_relative_output_path(&stamp.rel_path))
        .take(MAX_NATIVE_OUTPUT_STAMPS)
        .cloned()
        .collect();
    let marker = BuildMarkerV2 {
        v: 2,
        key: strict_key.map(str::to_owned),
        script_hash: script_hash.map(str::to_owned),
        node_abi: runtime_abi.map(|ctx| ctx.node_abi.clone()),
        arch: runtime_abi.map(|ctx| ctx.arch.clone()),
        native_outputs: safe_outputs,
    };
    let encoded = serde_json::to_string(&marker)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if encoded.len() as u64 > MAX_BUILD_MARKER_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "v2 build marker size {} exceeds cap {MAX_BUILD_MARKER_BYTES}",
                encoded.len()
            ),
        ));
    }
    write_build_marker(marker_path, Some(&encoded))
}

pub(super) fn write_build_marker(marker_path: &Path, key: Option<&str>) -> std::io::Result<()> {
    write_build_marker_with(marker_path, key, |marker_path, content| {
        lpm_common::write_file_atomic_with_options(
            marker_path,
            content,
            lpm_common::AtomicWriteOptions::new()
                .sync_file()
                .sync_parent(),
        )
    })
}

fn write_build_marker_with(
    marker_path: &Path,
    key: Option<&str>,
    write: impl FnOnce(&Path, &[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    match write(marker_path, key.unwrap_or_default().as_bytes()) {
        Ok(()) => Ok(()),
        Err(write_error) => match remove_build_marker_durably(marker_path) {
            Ok(()) => Err(write_error),
            Err(cleanup_error) => Err(std::io::Error::new(
                write_error.kind(),
                format!(
                    "{write_error}; additionally failed to clear the build marker: {cleanup_error}"
                ),
            )),
        },
    }
}

pub(super) fn remove_build_marker_durably(marker_path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(marker_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }

    #[cfg(unix)]
    {
        let parent = marker_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Why what a package's dependencies are keeps its build out of the cache;
/// `None` when they allow it.
fn dependency_bypass_reason(tools: &LifecycleTools) -> Option<&'static str> {
    // Build artifacts cannot represent linker-owned links that escape the package tree.
    if tools.has_nested_dependency {
        return Some("package contains a nested same-name dependency link");
    }
    // A workspace folder is the user's live files, which no key stands for.
    if !tools.workspace_read_dirs.is_empty() {
        return Some("package depends on a linked workspace folder");
    }
    None
}

pub(super) fn build_key_for_package(
    invocation: &BuildCacheInvocation,
    package: &ScriptablePackage,
    project_dir: &Path,
    tools: &LifecycleTools,
    scratch_path: &Path,
) -> Option<BuildCacheKey> {
    if let Some(reason) = dependency_bypass_reason(tools) {
        debug_bypass(reason);
        return None;
    }
    let Some(graph_key_digest) = package.graph_key_digest.as_ref() else {
        debug_bypass(&format!("{} has no v2 graph identity", package.name));
        return None;
    };
    let Some(native_kind) = native_build_kind(&package.name, &package.scripts) else {
        debug_bypass(&format!(
            "{} lifecycle command is not a recognized native build",
            package.name
        ));
        return None;
    };
    let selected_headers_dir = invocation
        .environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("HOME"))
        .map(|(_, value)| PathBuf::from(value))
        .or_else(dirs::home_dir)
        .and_then(|home| {
            super::script_execution::sandboxed_headers_dir(
                SandboxMode::Enforce,
                &SandboxOptions::with_deny_outbound_network(true),
                &home,
                &invocation.environment,
                Some(invocation.runtime_version()),
            )
        });
    let lifecycle_environment = build_lifecycle_environment(
        &invocation.environment,
        project_dir,
        scratch_path,
        Some(&tools.bin_dir),
        tools.project_bins,
        tools.node_gyp.as_ref(),
        selected_headers_dir.as_deref(),
        // Keep per-invocation temporary npmrc paths out of deterministic cache keys.
        None,
    );
    let mut build_environment: HashMap<_, _> = lifecycle_environment.iter().cloned().collect();
    let context = lpm_runner::npm_context::NpmScriptContext::new(
        Some(&package.name),
        Some(&package.version),
        &package.store_path,
        &std::env::current_dir().ok()?,
    )
    .without_pm_identity()
    .with_npm_command("install");
    let mut phase_environments = Vec::with_capacity(package.scripts.len());
    let mut scripts = Vec::with_capacity(EXECUTED_INSTALL_PHASES.len());
    for phase in EXECUTED_INSTALL_PHASES {
        if let Some(command) = package.scripts.get(*phase) {
            context.apply(&mut build_environment, phase, command);
            build_environment.remove(OsStr::new("npm_node_execpath"));
            phase_environments.push(hash_environment(&build_environment));
            scripts.push(BuildScriptFingerprint {
                phase: (*phase).to_string(),
                command: command.clone(),
            });
        }
    }
    if !build_visible_node_matches_trusted(invocation, &build_environment) {
        debug_bypass("build-visible Node does not match the trusted runtime");
        return None;
    }
    let toolchain_hash = if native_kind == NativeBuildKind::NativeToolchain {
        // With no developer directory, macOS's `cc` and `xcrun` are shims
        // that ask to install the Command Line Tools, and the fingerprint
        // probes run them outside the sandbox. Building uncached runs the
        // script in the sandbox, which refuses that service.
        #[cfg(target_os = "macos")]
        if toolchain_snapshot::probe_developer_dir(
            &invocation.trusted_toolchain_environment,
            lpm_common::platform::macos_selected_developer_dir,
        )
        .is_none()
        {
            debug_bypass("no Apple developer directory");
            return None;
        }
        let Some(hash) = invocation
            .native_toolchain_hash
            .get_or_init(|| {
                hash_host_toolchain_cached(
                    &invocation.trusted_toolchain_environment,
                    &invocation.project_dir,
                    invocation.toolchain_cache.as_ref(),
                )
                .ok()
            })
            .clone()
        else {
            debug_bypass("native toolchain fingerprint unavailable");
            return None;
        };
        let bin_index = lifecycle_bin_index(tools);
        let invoked_executables =
            hash_invoked_build_executables(package, &build_environment, Some(&bin_index));
        let visible =
            hash_build_visible_toolchain_executables(&build_environment, Some(&bin_index));
        hash_records([
            hash.as_bytes(),
            invoked_executables.as_bytes(),
            visible.as_bytes(),
        ])
    } else {
        RUNTIME_ONLY_TOOLCHAIN_FINGERPRINT.to_string()
    };
    let tools_hash = lifecycle_tools_identity(tools, invocation).ok()?;
    let toolchain_hash = hash_records([toolchain_hash.as_bytes(), tools_hash.as_bytes()]);
    let environment_hash = hash_records(phase_environments.iter().map(String::as_bytes));
    let dependency_closure_hash = invocation
        .dependency_closure_index
        .hash_for_package(package);
    let key = BuildCacheKey::derive(&BuildKeyInputs {
        source_integrity: package.source_integrity.clone(),
        graph_key_digest: graph_key_digest.clone(),
        dependency_closure_hash,
        scripts,
        platform: invocation.platform.clone(),
        runtime: invocation.runtime.clone(),
        sandbox: invocation.sandbox.clone(),
        environment_hash: environment_hash.clone(),
        toolchain_hash,
    });
    tracing::debug!(
        target: "lpm_cli::build_cache",
        package = %package.name,
        %environment_hash,
        build_key = %key.as_str(),
        "derived native build-cache key"
    );
    Some(key)
}

fn build_visible_node_matches_trusted(
    invocation: &BuildCacheInvocation,
    build_environment: &super::sandbox_env::ChildEnvironment,
) -> bool {
    let trusted = resolve_executable("node", &invocation.trusted_toolchain_environment);
    let build_visible = resolve_executable("node", build_environment);
    trusted.is_some() && trusted == build_visible
}

pub(super) fn read_v2_graph_key_digest(package_dir: &Path) -> Option<String> {
    let node_modules_dir = package_dir.ancestors().find(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name == "node_modules")
    })?;
    let link_dir = node_modules_dir.parent()?;
    let metadata = lpm_store::v2::LinkMeta::read_from(link_dir).ok()?;
    (node_modules_dir.join(&metadata.name) == package_dir).then_some(metadata.graph_key_digest_hex)
}

const RUNTIME_CACHE_SCHEMA: u32 = 2;
const RUNTIME_CACHE_MAX_BYTES: u64 = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CachedNodeRuntimeRecord {
    schema: u32,
    executable_identity: String,
    host_context: String,
    version: String,
    modules_abi: String,
    napi: String,
    engine: String,
    executable_hash: String,
    os: String,
    architecture: String,
    libc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedNodeRuntime {
    runtime: BuildRuntimeFingerprint,
    platform: BuildPlatformFingerprint,
}

fn runtime_cache_host_context(binary_header: Option<lpm_runtime::BinaryTarget>) -> String {
    format!(
        "{}:{}:{}:{}",
        std::env::consts::ARCH,
        lpm_common::platform::translated_by_rosetta(),
        binary_header.map_or("unknown", |t| t.arch),
        binary_header.and_then(|t| t.libc).unwrap_or("-"),
    )
}

fn runtime_cache_entry_path(
    cache_dir: &Path,
    executable_identity: &str,
    host_context: &str,
) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-build-runtime-cache-v2\0");
    hasher.update(executable_identity.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_context.as_bytes());
    cache_dir.join(format!("{}.json", hex::encode(hasher.finalize())))
}

fn read_cached_node_runtime(
    cache_dir: &Path,
    executable_identity: &str,
    host_context: &str,
) -> Option<ProbedNodeRuntime> {
    let path = runtime_cache_entry_path(cache_dir, executable_identity, host_context);
    let content =
        lpm_common::read_text_file_capped_nofollow(&path, RUNTIME_CACHE_MAX_BYTES).ok()?;
    let record: CachedNodeRuntimeRecord = serde_json::from_str(&content).ok()?;
    if record.schema != RUNTIME_CACHE_SCHEMA
        || record.executable_identity != executable_identity
        || record.host_context != host_context
    {
        return None;
    }
    Some(ProbedNodeRuntime {
        runtime: BuildRuntimeFingerprint {
            runtime: "node".into(),
            version: record.version,
            modules_abi: record.modules_abi,
            napi: record.napi,
            engine: record.engine,
            executable_hash: record.executable_hash,
        },
        platform: BuildPlatformFingerprint {
            os: record.os,
            architecture: record.architecture,
            libc: record.libc,
            cpu_features_hash: cpu_features_hash(),
        },
    })
}

fn write_cached_node_runtime(
    cache_dir: &Path,
    executable_identity: &str,
    host_context: &str,
    probed: &ProbedNodeRuntime,
) {
    if std::fs::create_dir_all(cache_dir).is_err() {
        return;
    }
    let path = runtime_cache_entry_path(cache_dir, executable_identity, host_context);
    let record = CachedNodeRuntimeRecord {
        schema: RUNTIME_CACHE_SCHEMA,
        executable_identity: executable_identity.to_owned(),
        host_context: host_context.to_owned(),
        version: probed.runtime.version.clone(),
        modules_abi: probed.runtime.modules_abi.clone(),
        napi: probed.runtime.napi.clone(),
        engine: probed.runtime.engine.clone(),
        executable_hash: probed.runtime.executable_hash.clone(),
        os: probed.platform.os.clone(),
        architecture: probed.platform.architecture.clone(),
        libc: probed.platform.libc.clone(),
    };
    if let Ok(bytes) = serde_json::to_vec(&record) {
        let _ = lpm_common::write_file_atomic(&path, bytes);
    }
}

/// Canonical list of environment variables that override native addon target
/// ABI/platform selection (shared between build-cache keying and workspace ABI
/// isolation).
pub(crate) const ABI_OVERRIDE_ENV_VARS: &[&str] = &[
    "npm_config_target_platform",
    "npm_config_platform",
    "npm_config_target_arch",
    "npm_config_arch",
    "npm_config_target_libc",
    "npm_config_libc",
    "npm_config_runtime",
    "npm_config_target",
    "npm_config_disturl",
    "npm_config_build_from_source",
    "ELECTRON_VERSION",
    "ELECTRON_CUSTOM_VERSION",
];

/// Exact-then-case-insensitive lookup for an ABI override environment variable
/// (matching [`apply_abi_target_env_overrides`] on every platform).
pub(crate) fn lookup_abi_env_var<'a>(
    vars: impl IntoIterator<Item = (&'a OsStr, &'a OsStr)>,
    name: &str,
) -> Option<String> {
    let mut exact = None;
    let mut matches: Vec<(&OsStr, &OsStr)> = Vec::new();
    for (k, v) in vars {
        if k == OsStr::new(name) {
            let trimmed = v.to_string_lossy().trim().to_owned();
            if !trimmed.is_empty() {
                exact = Some(trimmed);
                break;
            }
        } else if k.eq_ignore_ascii_case(name) {
            matches.push((k, v));
        }
    }
    if exact.is_some() {
        return exact;
    }
    matches.sort_unstable_by_key(|(key, _)| key.as_encoded_bytes());
    matches
        .into_iter()
        .map(|(_, value)| value.to_string_lossy().trim().to_owned())
        .find(|value| !value.is_empty())
}

fn apply_abi_target_env_overrides(
    environment: &super::sandbox_env::ChildEnvironment,
    runtime: &mut BuildRuntimeFingerprint,
    platform: &mut BuildPlatformFingerprint,
) {
    let lookup = |name: &str| -> Option<String> {
        lookup_abi_env_var(
            environment
                .iter()
                .map(|(k, v)| (k.as_os_str(), v.as_os_str())),
            name,
        )
    };
    if let Some(target_platform) =
        lookup("npm_config_target_platform").or_else(|| lookup("npm_config_platform"))
    {
        platform.os = target_platform;
    }
    if let Some(target_arch) =
        lookup("npm_config_target_arch").or_else(|| lookup("npm_config_arch"))
    {
        platform.architecture = target_arch;
    }
    if let Some(target_libc) =
        lookup("npm_config_target_libc").or_else(|| lookup("npm_config_libc"))
    {
        platform.libc = target_libc;
    }

    const ABI_RUNTIME_OVERRIDE_VARS: &[&str] = &[
        "npm_config_runtime",
        "npm_config_target",
        "npm_config_disturl",
        "npm_config_build_from_source",
        "ELECTRON_VERSION",
        "ELECTRON_CUSTOM_VERSION",
    ];
    let mut abi_records = Vec::new();
    for &name in ABI_RUNTIME_OVERRIDE_VARS {
        if let Some(value) = lookup(name) {
            abi_records.push(format!("{name}={value}"));
        }
    }
    if !abi_records.is_empty() {
        let digest = hash_records(abi_records.iter().map(String::as_bytes));
        runtime.runtime = format!("{}+abi:{digest}", runtime.runtime);
    }
}

fn detect_node_runtime(
    environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    runtime_cache_dir: Option<&Path>,
) -> Option<ProbedNodeRuntime> {
    let executable = resolve_trusted_executable("node", environment, project_dir)?;
    let binary_header =
        lpm_runtime::effective_runtime::binary_target_for_path(&executable.canonical_target);
    let cacheable_binary = binary_header.is_some()
        && lpm_runtime::effective_runtime::is_self_contained_native_node_binary(
            &executable.canonical_target,
        );
    let host_context = runtime_cache_host_context(binary_header);
    if cacheable_binary
        && let Some(cache_dir) = runtime_cache_dir
        && let Some(cached) =
            read_cached_node_runtime(cache_dir, &executable.identity, &host_context)
    {
        return Some(cached);
    }

    let probe_environment = toolchain_probe_environment(environment);
    let output = run_bounded_toolchain_probe(
        &executable.invocation_path,
        &[
            "-p",
            "JSON.stringify({version:process.version,modules:process.versions.modules||'',napi:process.versions.napi||'',engine:process.versions.v8||'',execPath:process.execPath,platform:process.platform||'',arch:process.arch||''})",
        ],
        &probe_environment,
    )?;
    if !output.status.success() {
        return None;
    }
    if output.stdout.total_bytes > TOOLCHAIN_PROBE_OUTPUT_LIMIT as u64 {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout.retained).ok()?;
    let exec_path = PathBuf::from(value.get("execPath")?.as_str()?);
    let exec_header = lpm_runtime::effective_runtime::binary_target_for_path(&exec_path);
    let fallback_platform = PlatformTuple::current();
    let os = value
        .get("platform")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or(fallback_platform.os);
    let architecture = value
        .get("arch")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            exec_header
                .and_then(|target| lpm_common::platform::rust_arch_to_npm_cpu(target.arch))
                .map(str::to_owned)
        })
        .unwrap_or(fallback_platform.cpu);
    let libc = if os == "linux" {
        exec_header
            .and_then(|target| target.libc)
            .map(str::to_owned)
            .or(fallback_platform.libc)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let probed = ProbedNodeRuntime {
        runtime: BuildRuntimeFingerprint {
            runtime: "node".into(),
            version: value
                .get("version")?
                .as_str()?
                .trim_start_matches('v')
                .into(),
            modules_abi: value.get("modules")?.as_str()?.into(),
            napi: value.get("napi")?.as_str()?.into(),
            engine: value.get("engine")?.as_str()?.into(),
            executable_hash: runtime_executable_identity(&exec_path).ok()?,
        },
        platform: BuildPlatformFingerprint {
            os,
            architecture,
            libc,
            cpu_features_hash: cpu_features_hash(),
        },
    };
    if cacheable_binary
        && let Some(cache_dir) = runtime_cache_dir
        && exec_path
            .canonicalize()
            .ok()
            .is_some_and(|canonical_exec| canonical_exec == executable.canonical_target)
    {
        write_cached_node_runtime(cache_dir, &executable.identity, &host_context, &probed);
    }
    Some(probed)
}

#[cfg(test)]
fn hash_lockfile_graph(lockfile: &lpm_lockfile::Lockfile) -> String {
    let mut rows = Vec::with_capacity(lockfile.packages.len() + lockfile.patches.len() + 1);
    rows.push("graph-schema\0v2".to_string());
    for package in &lockfile.packages {
        let mut dependencies = package.dependencies.clone();
        dependencies.sort_unstable();
        let mut aliases = package.alias_dependencies.clone();
        aliases.sort_unstable();
        let mut peers = package.peers.clone();
        peers.sort_unstable();
        rows.push(format!(
            "package\0{}\0{}\0{}\0{}\0deps\0{}\0aliases\0{}\0peers\0{}",
            package.name,
            package.version,
            package.integrity.as_deref().unwrap_or(""),
            package.source.as_deref().unwrap_or(""),
            dependencies.join("\0"),
            aliases
                .iter()
                .map(|[local, target]| format!("{local}\0{target}"))
                .collect::<Vec<_>>()
                .join("\0"),
            peers.join("\0")
        ));
    }
    for (package, patch) in &lockfile.patches {
        rows.push(format_patch_row_for_version(package, patch, None));
    }
    for (local, target) in &lockfile.root_aliases {
        rows.push(format!("root-alias\0{local}\0{target}"));
    }
    rows.sort_unstable();
    hash_records(rows.iter().map(String::as_bytes))
}

/// Hash an environment as sorted `name\0value` records of raw bytes. For UTF-8
/// entries these are the bytes the earlier string records hashed.
fn hash_environment(environment: &super::sandbox_env::ChildEnvironment) -> String {
    let mut records = environment.iter().collect::<Vec<_>>();
    records.sort_unstable_by_key(|(left, _)| *left);
    hash_records(records.into_iter().map(|(name, value)| {
        let (name, value) = (name.as_encoded_bytes(), value.as_encoded_bytes());
        let mut record = Vec::with_capacity(name.len() + value.len() + 1);
        record.extend_from_slice(name);
        record.push(0);
        record.extend_from_slice(value);
        record
    }))
}

fn trusted_toolchain_environment(
    environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> super::sandbox_env::ChildEnvironment {
    let mut trusted = environment.clone();
    let inherited_path = environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map_or(OsStr::new(default_toolchain_path()), |(_, value)| {
            value.as_os_str()
        });
    let search_dirs = std::env::split_paths(inherited_path)
        .filter(|directory| !is_project_controlled_path(directory, project_dir))
        .collect::<Vec<_>>();
    let path = std::env::join_paths(search_dirs)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default_toolchain_path().into());
    trusted.retain(|key, _| !key.eq_ignore_ascii_case("PATH"));
    trusted.insert("PATH".into(), path);
    trusted
}

fn default_toolchain_path() -> &'static str {
    #[cfg(unix)]
    {
        "/usr/local/bin:/usr/bin:/bin"
    }
    #[cfg(windows)]
    {
        r"C:\Windows\System32;C:\Windows;C:\Windows\System32\Wbem"
    }
    #[cfg(not(any(unix, windows)))]
    {
        "/usr/bin:/bin"
    }
}

fn is_project_controlled_path(path: &Path, project_dir: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component.as_os_str() == "node_modules")
        || path.starts_with(project_dir)
    {
        return true;
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    let canonical_project =
        std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    canonical.starts_with(canonical_project)
        || canonical
            .components()
            .any(|component| component.as_os_str() == "node_modules")
}

#[derive(Clone)]
struct TrustedExecutable {
    invocation_path: PathBuf,
    canonical_target: PathBuf,
    identity: String,
}

fn resolve_trusted_executable(
    executable: &str,
    environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> Option<TrustedExecutable> {
    let invocation_path = resolve_executable(executable, environment)?;
    let canonical_target = std::fs::canonicalize(&invocation_path).ok()?;
    if is_project_controlled_path(&invocation_path, project_dir)
        || is_project_controlled_path(&canonical_target, project_dir)
    {
        return None;
    }
    let identity = runtime_executable_identity(&canonical_target).ok()?;
    Some(TrustedExecutable {
        invocation_path,
        canonical_target,
        identity,
    })
}

fn toolchain_probe_environment(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
) -> super::sandbox_env::ChildEnvironment {
    // The full lifecycle environment can contain loader/runtime hooks that execute code
    // before the lifecycle sandbox exists. Probes receive only data-bearing inputs.
    const PASSTHROUGH: &[&str] = &[
        "PATH",
        "SDKROOT",
        "DEVELOPER_DIR",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "PKG_CONFIG_SYSROOT_DIR",
    ];
    let mut probe_environment = HashMap::with_capacity(PASSTHROUGH.len() + 4);
    for name in PASSTHROUGH {
        if let Some((key, value)) = trusted_environment
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
        {
            probe_environment.insert(key.clone(), value.clone());
        }
    }
    probe_environment.insert("LANG".into(), "C".into());
    probe_environment.insert("LC_ALL".into(), "C".into());
    // Node aborts at startup on Windows when it can't find the system
    // directory to load its random number provider from. Windows is asked
    // where that is, so the variable can't send a probe's libraries
    // elsewhere.
    #[cfg(windows)]
    if let Ok(system) = lpm_common::platform::windows_system_directory()
        && let Some(windows) = system.parent()
    {
        for name in ["SystemRoot", "windir"] {
            probe_environment.insert(name.into(), windows.as_os_str().to_owned());
        }
    }
    probe_environment
}

/// What the host's `executable` prints for `args`, run as a toolchain
/// probe is: not at all when the project controls the executable, and
/// otherwise with only data-bearing environment, a time limit and bounded
/// output. `None` when it isn't found, isn't run, fails, or prints more
/// than a probe keeps.
#[cfg(windows)]
pub(super) fn trusted_host_output(
    executable: &str,
    args: &[&str],
    environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> Option<String> {
    let invocation = resolve_executable(executable, environment)?;
    let canonical = std::fs::canonicalize(&invocation).ok()?;
    if is_project_controlled_path(&invocation, project_dir)
        || is_project_controlled_path(&canonical, project_dir)
    {
        return None;
    }
    let probe_environment = toolchain_probe_environment(environment);
    let output = run_bounded_toolchain_probe(&invocation, args, &probe_environment)?;
    let complete = usize::try_from(output.stdout.total_bytes) == Ok(output.stdout.retained.len());
    (output.status.success() && complete)
        .then(|| String::from_utf8(output.stdout.retained).ok())
        .flatten()
}

struct ProbeStream {
    retained: Vec<u8>,
    digest: [u8; 32],
    total_bytes: u64,
}

impl ProbeStream {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.retained.len()
    }
}

struct ToolchainProbeOutput {
    status: std::process::ExitStatus,
    stdout: ProbeStream,
    stderr: ProbeStream,
}

fn read_bounded_probe_stream<R: Read>(mut reader: R) -> ProbeStream {
    let mut retained = Vec::with_capacity(8 * 1024);
    let mut chunk = [0_u8; 64 * 1024];
    let mut hasher = Sha256::new();
    let mut total_bytes = 0_u64;
    while let Ok(read) = reader.read(&mut chunk) {
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
        total_bytes = total_bytes.saturating_add(read as u64);
        let remaining = TOOLCHAIN_PROBE_OUTPUT_LIMIT.saturating_sub(retained.len());
        retained.extend_from_slice(&chunk[..read.min(remaining)]);
    }
    ProbeStream {
        retained,
        digest: hasher.finalize().into(),
        total_bytes,
    }
}

fn terminate_toolchain_probe(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        // SAFETY: the child is placed in a fresh process group immediately before spawn.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

pub(super) fn probe_node_version_bounded(
    executable: &Path,
    environment: &super::sandbox_env::ChildEnvironment,
) -> Option<String> {
    let output = run_bounded_toolchain_probe(executable, &["--version"], environment)?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout.retained).ok()?;
    let trimmed = text.trim().trim_start_matches(['v', 'V']);
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn run_bounded_toolchain_probe(
    executable: &Path,
    args: &[&str],
    environment: &super::sandbox_env::ChildEnvironment,
) -> Option<ToolchainProbeOutput> {
    run_bounded_toolchain_probe_with_timeout(executable, args, environment, TOOLCHAIN_PROBE_TIMEOUT)
}

fn drain_probe_channels_bounded<T>(
    stdout_rx: std::sync::mpsc::Receiver<T>,
    stderr_rx: std::sync::mpsc::Receiver<T>,
) {
    let drain_deadline = Instant::now() + Duration::from_millis(200);
    if let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) {
        let _ = stdout_rx.recv_timeout(remaining);
    }
    if let Some(remaining) = drain_deadline.checked_duration_since(Instant::now()) {
        let _ = stderr_rx.recv_timeout(remaining);
    }
}

fn run_bounded_toolchain_probe_with_timeout(
    executable: &Path,
    args: &[&str],
    environment: &super::sandbox_env::ChildEnvironment,
    timeout: Duration,
) -> Option<ToolchainProbeOutput> {
    let mut command = Command::new(executable);
    command
        .args(args)
        .env_clear()
        .envs(environment)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.current_dir("/");
        command.process_group(0);
    }
    let mut child = command.spawn().ok()?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        terminate_toolchain_probe(&mut child);
        let _ = child.wait();
        return None;
    };
    let pipe_state = Arc::new((Mutex::new(0_u8), Condvar::new()));
    let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel(1);
    let stdout_pipe_state = Arc::clone(&pipe_state);
    std::thread::spawn(move || {
        let stream = read_bounded_probe_stream(stdout);
        let _ = stdout_tx.send(stream);
        let (lock, cvar) = &*stdout_pipe_state;
        let mut done = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *done += 1;
        cvar.notify_all();
    });
    let (stderr_tx, stderr_rx) = std::sync::mpsc::sync_channel(1);
    let stderr_pipe_state = Arc::clone(&pipe_state);
    std::thread::spawn(move || {
        let stream = read_bounded_probe_stream(stderr);
        let _ = stderr_tx.send(stream);
        let (lock, cvar) = &*stderr_pipe_state;
        let mut done = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *done += 1;
        cvar.notify_all();
    });

    let started = Instant::now();
    let deadline = started + timeout;
    let (lock, cvar) = &*pipe_state;
    let mut done_guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while *done_guard < 2 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            drop(done_guard);
            terminate_toolchain_probe(&mut child);
            let _ = child.wait();
            drain_probe_channels_bounded(stdout_rx, stderr_rx);
            return None;
        };
        let (guard, timeout_result) = cvar
            .wait_timeout(done_guard, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        done_guard = guard;
        if timeout_result.timed_out() && *done_guard < 2 {
            drop(done_guard);
            terminate_toolchain_probe(&mut child);
            let _ = child.wait();
            drain_probe_channels_bounded(stdout_rx, stderr_rx);
            return None;
        }
    }
    drop(done_guard);

    let mut backoff = Duration::from_micros(200);
    let status = loop {
        match child.try_wait() {
            Ok(Some(exit_status)) => break exit_status,
            Ok(None) => {}
            Err(_) => {
                terminate_toolchain_probe(&mut child);
                let _ = child.wait();
                drain_probe_channels_bounded(stdout_rx, stderr_rx);
                return None;
            }
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            terminate_toolchain_probe(&mut child);
            let _ = child.wait();
            drain_probe_channels_bounded(stdout_rx, stderr_rx);
            return None;
        };
        std::thread::sleep(backoff.min(remaining));
        backoff = (backoff * 2).min(Duration::from_millis(5));
    };
    let stdout = stdout_rx.recv_timeout(Duration::from_millis(200)).ok()?;
    let stderr = stderr_rx.recv_timeout(Duration::from_millis(200)).ok()?;
    Some(ToolchainProbeOutput {
        status,
        stdout,
        stderr,
    })
}

fn run_indexed_jobs_bounded<T: Send>(
    job_count: usize,
    max_concurrency: usize,
    job: impl Fn(usize) -> T + Sync,
) -> Vec<Option<T>> {
    if job_count == 0 {
        return Vec::new();
    }
    let next = AtomicUsize::new(0);
    let results = Mutex::new((0..job_count).map(|_| None).collect::<Vec<_>>());
    std::thread::scope(|scope| {
        for _ in 0..job_count.min(max_concurrency.max(1)) {
            let next = &next;
            let results = &results;
            let job = &job;
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= job_count {
                        break;
                    }
                    let output = job(index);
                    results
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)[index] = Some(output);
                }
            });
        }
    });
    results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(all(test, unix))]
fn hash_toolchain(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
    build_environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
) -> std::io::Result<String> {
    hash_toolchain_cached(trusted_environment, build_environment, project_dir, None)
}

#[cfg(all(test, unix))]
fn hash_toolchain_cached(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
    build_environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    cache: Option<&ToolchainFingerprintCache>,
) -> std::io::Result<String> {
    let host_fingerprint = hash_host_toolchain_cached(trusted_environment, project_dir, cache)?;
    let build_visible_fingerprint =
        hash_build_visible_toolchain_executables(build_environment, None);
    Ok(hash_records([
        host_fingerprint.as_bytes(),
        build_visible_fingerprint.as_bytes(),
    ]))
}

fn hash_host_toolchain_cached(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
    project_dir: &Path,
    cache: Option<&ToolchainFingerprintCache>,
) -> std::io::Result<String> {
    let mut resolved = HashMap::with_capacity(TOOLCHAIN_PROBES.len());
    let trusted_executables = TOOLCHAIN_PROBES
        .iter()
        .map(|(program, _)| {
            resolved
                .entry(*program)
                .or_insert_with(|| {
                    resolve_trusted_executable(program, trusted_environment, project_dir)
                })
                .clone()
        })
        .collect::<Vec<_>>();
    let base_key =
        toolchain_snapshot_base_key(trusted_environment, &trusted_executables, project_dir);
    let mut compute = || compute_toolchain_fingerprint(trusted_environment, &trusted_executables);
    let host_fingerprint = match cache {
        Some(cache) => cached_toolchain_fingerprint(
            cache,
            &base_key,
            trusted_environment,
            project_dir,
            &mut compute,
        )?,
        None => compute()?.fingerprint,
    };
    Ok(host_fingerprint)
}

fn toolchain_snapshot_base_key(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
    trusted_executables: &[Option<TrustedExecutable>],
    project_dir: &Path,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-toolchain-snapshot-base-v1\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    hasher.update(crate::build_version::version().as_bytes());
    hasher.update(b"\0");
    let probe_environment = toolchain_probe_environment(trusted_environment);
    hasher.update(hash_environment(&probe_environment).as_bytes());
    if let Some(home) = trusted_environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("HOME"))
        .map(|(_, value)| value)
    {
        hash_os_path(&mut hasher, Path::new(home));
    }
    for (index, ((program, args), executable)) in
        TOOLCHAIN_PROBES.iter().zip(trusted_executables).enumerate()
    {
        hasher.update(index.to_le_bytes());
        hasher.update(program.as_bytes());
        for argument in *args {
            hasher.update(b"\0");
            hasher.update(argument.as_bytes());
        }
        if let Some(executable) = executable
            && !is_project_controlled_path(&executable.invocation_path, project_dir)
        {
            hash_os_path(&mut hasher, &executable.invocation_path);
            hasher.update(executable.identity.as_bytes());
        }
        hasher.update(b"\x1e");
    }
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn hash_build_visible_toolchain_executables(
    build_environment: &super::sandbox_env::ChildEnvironment,
    bin_index: Option<&HashMap<&Path, &lpm_linker::v2::LifecycleBin>>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-build-visible-toolchain-v1\0");
    let mut identities = HashMap::with_capacity(TOOLCHAIN_PROBES.len());
    for (program, args) in TOOLCHAIN_PROBES {
        hasher.update(program.as_bytes());
        for argument in *args {
            hasher.update(b"\0");
            hasher.update(argument.as_bytes());
        }
        if let Some((executable, identity)) = identities
            .entry(*program)
            .or_insert_with(|| {
                let executable = resolve_executable(program, build_environment)?;
                let identity = build_executable_identity(&executable, bin_index).ok()?;
                Some((executable, identity))
            })
            .as_ref()
        {
            hash_os_path(&mut hasher, executable);
            hasher.update(identity.as_bytes());
        }
        hasher.update(b"\x1e");
    }
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn compute_toolchain_fingerprint(
    trusted_environment: &super::sandbox_env::ChildEnvironment,
    trusted_executables: &[Option<TrustedExecutable>],
) -> std::io::Result<ComputedToolchainFingerprint> {
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-toolchain-host-v7\0");
    let probe_environment = toolchain_probe_environment(trusted_environment);
    let probe_outputs = run_indexed_jobs_bounded(
        TOOLCHAIN_PROBES.len(),
        TOOLCHAIN_PROBE_CONCURRENCY,
        |index| {
            let (_, args) = TOOLCHAIN_PROBES[index];
            let executable = trusted_executables[index].as_ref()?;
            run_bounded_toolchain_probe(&executable.invocation_path, args, &probe_environment)
        },
    )
    .into_iter()
    .map(Option::flatten)
    .collect::<Vec<_>>();
    for (((program, args), executable), output) in TOOLCHAIN_PROBES
        .iter()
        .zip(trusted_executables)
        .zip(&probe_outputs)
    {
        hasher.update(program.as_bytes());
        hasher.update(b"\0");
        for argument in *args {
            hasher.update(argument.as_bytes());
            hasher.update(b"\0");
        }
        if let Some(output) = output {
            hasher.update(output.status.code().unwrap_or(-1).to_le_bytes());
            hasher.update(output.stdout.total_bytes.to_le_bytes());
            hasher.update(output.stdout.digest);
            hasher.update(output.stderr.total_bytes.to_le_bytes());
            hasher.update(output.stderr.digest);
        }
        if let Some(executable) = executable {
            hasher.update(b"trusted\0");
            hash_os_path(&mut hasher, &executable.invocation_path);
            hasher.update(executable.identity.as_bytes());
        }
        hasher.update(b"\x1e");
    }
    #[cfg(target_os = "linux")]
    const OS_STATE_FILES: &[&str] = &["/etc/os-release", "/etc/ld.so.cache"];
    #[cfg(target_os = "macos")]
    const OS_STATE_FILES: &[&str] = &["/System/Library/CoreServices/SystemVersion.plist"];
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const OS_STATE_FILES: &[&str] = &[];
    for path in OS_STATE_FILES.iter().map(Path::new) {
        hash_optional_file(path, &mut hasher)?;
    }
    let host_state_paths = host_package_state_paths()
        .iter()
        .map(Path::new)
        .collect::<Vec<_>>();
    hash_host_package_state(&host_state_paths, &mut hasher)?;
    let pkg_config_pc_path =
        TOOLCHAIN_PROBES
            .iter()
            .zip(&probe_outputs)
            .find_map(|((program, args), output)| {
                (*program == "pkg-config"
                    && *args == ["--variable=pc_path", "pkg-config"]
                    && output.as_ref().is_some_and(|value| {
                        value.status.success()
                            && value.stdout.total_bytes <= TOOLCHAIN_PROBE_OUTPUT_LIMIT as u64
                    }))
                .then(|| {
                    output
                        .as_ref()
                        .map(|value| value.stdout.retained.as_slice())
                })
                .flatten()
            });
    let pkg_config_paths = pkg_config_search_paths(trusted_environment, pkg_config_pc_path);
    hash_pkg_config_directories(&pkg_config_paths, &mut hasher)?;
    #[cfg(target_os = "macos")]
    const HOMEBREW_CELLARS: &[&str] = &["/opt/homebrew/Cellar", "/usr/local/Cellar"];
    #[cfg(target_os = "linux")]
    const HOMEBREW_CELLARS: &[&str] = &["/home/linuxbrew/.linuxbrew/Cellar"];
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const HOMEBREW_CELLARS: &[&str] = &[];
    for cellar in HOMEBREW_CELLARS.iter().map(Path::new) {
        hash_homebrew_state(cellar, &mut hasher)?;
    }
    #[cfg(target_os = "macos")]
    for receipts in [
        Path::new("/var/db/receipts"),
        Path::new("/Library/Apple/System/Library/Receipts"),
    ] {
        hash_directory_files_with_extension(receipts, "plist", &mut hasher)?;
    }
    if let Some(home) = trusted_environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("HOME"))
        .map(|(_, value)| PathBuf::from(value))
        .or_else(dirs::home_dir)
    {
        let header_roots =
            super::script_execution::node_gyp_header_candidate_roots(&home, trusted_environment);
        hash_selected_node_gyp_headers(&header_roots, &mut hasher)?;
    }
    Ok(ComputedToolchainFingerprint {
        fingerprint: format!("sha256-{}", hex::encode(hasher.finalize())),
        pkg_config_paths,
    })
}

#[cfg(target_os = "linux")]
fn host_package_state_paths() -> &'static [&'static str] {
    &[
        "/var/lib/dpkg/status",
        "/var/lib/apt/extended_states",
        "/var/lib/rpm/Packages",
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/Packages",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/lib/apk/db/installed",
        "/var/lib/pacman/local",
    ]
}

#[cfg(not(target_os = "linux"))]
fn host_package_state_paths() -> &'static [&'static str] {
    &[]
}

fn hash_host_package_state(paths: &[&Path], hasher: &mut Sha256) -> std::io::Result<()> {
    hasher.update(b"host-package-state-v1\0");
    for path in paths {
        if path.is_dir() {
            hash_directory_tree(path, hasher)?;
        } else {
            hash_optional_file(path, hasher)?;
        }
    }
    Ok(())
}

fn pkg_config_search_paths(
    environment: &super::sandbox_env::ChildEnvironment,
    default_search_path: Option<&[u8]>,
) -> Vec<PathBuf> {
    let mut search_path = environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PKG_CONFIG_PATH"))
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    if let Some(default_search_path) = default_search_path {
        if !search_path.is_empty() {
            search_path.push(":");
        }
        #[cfg(unix)]
        search_path.push(<OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(
            default_search_path.trim_ascii(),
        ));
        #[cfg(not(unix))]
        search_path.push(String::from_utf8_lossy(default_search_path).trim());
    }
    let mut paths = std::env::split_paths(&search_path)
        .filter(|path| !path.as_os_str().is_empty())
        .collect::<Vec<_>>();
    paths.sort_unstable();
    paths.dedup();
    paths
}

fn hash_pkg_config_directories(paths: &[PathBuf], hasher: &mut Sha256) -> std::io::Result<()> {
    for path in paths {
        hash_directory_tree(path, hasher)?;
    }
    Ok(())
}

pub(super) fn hash_selected_node_gyp_headers(
    roots: &[PathBuf],
    hasher: &mut Sha256,
) -> std::io::Result<()> {
    hasher.update(b"node-gyp-state-v3\0");
    for root in roots {
        hash_os_path(hasher, root);
        hash_node_gyp_state(root, hasher)?;
    }
    Ok(())
}

fn hash_node_gyp_state(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hasher.update(b"node-gyp-state-v2\0");
    let mut versions = match std::fs::read_dir(root) {
        Ok(entries) => entries.collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            hasher.update(b"absent\x1e");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    versions.sort_unstable_by_key(std::fs::DirEntry::file_name);
    for version in versions {
        if !version.file_type()?.is_dir() {
            continue;
        }
        hash_os_path(hasher, Path::new(&version.file_name()));
        for relative in [
            "installVersion",
            "common.gypi",
            "include/node/node_version.h",
            "include/node/config.gypi",
        ] {
            hash_optional_file(&version.path().join(relative), hasher)?;
        }
    }
    Ok(())
}

fn hash_homebrew_state(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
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
    for formula in formulae {
        if !formula.file_type()?.is_dir() {
            continue;
        }
        let formula_name = formula.file_name();
        hash_os_path(hasher, Path::new(&formula_name));
        let mut versions = std::fs::read_dir(formula.path())?.collect::<Result<Vec<_>, _>>()?;
        versions.sort_unstable_by_key(std::fs::DirEntry::file_name);
        for version in versions {
            if !version.file_type()?.is_dir() {
                continue;
            }
            let version_name = version.file_name();
            hash_os_path(hasher, Path::new(&version_name));
            hash_optional_file(&version.path().join("INSTALL_RECEIPT.json"), hasher)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn hash_directory_files_with_extension(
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
        hash_optional_file(&path, hasher)?;
    }
    Ok(())
}

fn hash_optional_file(path: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hash_os_path(hasher, path);
    match std::fs::File::open(path) {
        Ok(mut file) => {
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => hasher.update(b"absent"),
        Err(error) => return Err(error),
    }
    hasher.update(b"\x1e");
    Ok(())
}

fn lifecycle_bin_index(tools: &LifecycleTools) -> HashMap<&Path, &lpm_linker::v2::LifecycleBin> {
    let mut index = HashMap::with_capacity(tools.bins.len() * 2);
    for bin in &tools.bins {
        index.entry(bin.shim.as_path()).or_insert(bin);
        index.entry(bin.target.as_path()).or_insert(bin);
    }
    index
}

fn hash_invoked_build_executables(
    package: &ScriptablePackage,
    environment: &super::sandbox_env::ChildEnvironment,
    bin_index: Option<&HashMap<&Path, &lpm_linker::v2::LifecycleBin>>,
) -> String {
    let mut identities = Vec::new();
    for command in package.scripts.values() {
        let Some(segments) = shell_command_segments(command) else {
            continue;
        };
        for words in segments {
            let Some(command_index) = words
                .iter()
                .position(|word| !is_environment_assignment(word))
            else {
                continue;
            };
            let executable = &words[command_index];
            let Some(path) = resolve_executable(executable, environment) else {
                continue;
            };
            if let Ok(identity) = build_executable_identity(&path, bin_index) {
                identities.push(format!("{executable}\0{identity}"));
            }
        }
    }
    identities.sort_unstable();
    hash_records(identities.iter().map(String::as_bytes))
}

fn lifecycle_bin_identity(bin: &lpm_linker::v2::LifecycleBin) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"lifecycle-bin-v2\0");
    hash_os_path(&mut hasher, &bin.target);
    if std::fs::symlink_metadata(&bin.shim)?
        .file_type()
        .is_symlink()
    {
        hash_os_path(&mut hasher, &std::fs::read_link(&bin.shim)?);
    } else {
        let recipe =
            lpm_common::read_file_capped(&bin.shim, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        hasher.update(recipe);
    }
    Ok(format!("sha256-{}", hex::encode(hasher.finalize())))
}

fn build_executable_identity(
    path: &Path,
    bin_index: Option<&HashMap<&Path, &lpm_linker::v2::LifecycleBin>>,
) -> std::io::Result<String> {
    if let Some(bin) = bin_index.and_then(|index| index.get(path).copied()) {
        return lifecycle_bin_identity(bin);
    }
    runtime_executable_identity(path)
}

fn cached_dependency_input_hash(
    invocation: &BuildCacheInvocation,
    directory: &Path,
) -> std::io::Result<String> {
    // Acquire only the outer map briefly to get a per-directory single-flight
    // slot so concurrent rebuild workers hash distinct trees in parallel.
    let slot = {
        let mut cache = invocation
            .dependency_input_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            cache
                .entry(directory.to_path_buf())
                .or_insert_with(|| Arc::new(Mutex::new(None))),
        )
    };
    let mut entry = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(fingerprint) = entry.as_ref() {
        return Ok(fingerprint.clone());
    }
    let mut hasher = Sha256::new();
    hash_os_path(&mut hasher, directory);
    hash_directory_tree(directory, &mut hasher)?;
    let fingerprint = format!("sha256-{}", hex::encode(hasher.finalize()));
    *entry = Some(fingerprint.clone());
    Ok(fingerprint)
}

fn lifecycle_tools_identity(
    tools: &LifecycleTools,
    invocation: &BuildCacheInvocation,
) -> std::io::Result<String> {
    let mut identities = Vec::with_capacity(
        tools.graph_identities.len() + tools.bins.len() + tools.read_dirs.len() + 1,
    );
    identities.extend(tools.graph_identities.iter().cloned());
    for bin in &tools.bins {
        identities.push(format!("{}\0{}", bin.name, lifecycle_bin_identity(bin)?));
    }
    // npm's modules hold the offered node-gyp and what it requires. They
    // are fingerprinted by content like a dependency's directory: the
    // command's text names only a version.
    let offered_modules = tools.node_gyp.as_ref().map(|offered| &offered.modules);
    for directory in tools
        .read_dirs
        .iter()
        .filter(|directory| **directory != tools.bin_dir)
        .chain(offered_modules)
    {
        identities.push(cached_dependency_input_hash(invocation, directory)?);
    }
    identities.sort_unstable();
    Ok(hash_records(identities.iter().map(String::as_bytes)))
}

fn resolve_executable(
    executable: &str,
    environment: &super::sandbox_env::ChildEnvironment,
) -> Option<PathBuf> {
    let executable_path = Path::new(executable);
    if executable_path.components().count() > 1 {
        return executable_path
            .is_file()
            .then(|| executable_path.to_path_buf());
    }
    let path = environment
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value)?;
    let has_ext = executable_path.extension().is_some();
    for directory in std::env::split_paths(path) {
        #[cfg(windows)]
        if !has_ext {
            for ext in ["exe", "cmd", "bat"] {
                let candidate = directory.join(format!("{executable}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        let _ = has_ext;
        let candidate = directory.join(executable);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn hash_directory_tree(root: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
    hasher.update(b"directory-tree-v2\0");
    if !root.exists() {
        hasher.update(b"absent");
        return Ok(());
    }
    let mut pending = vec![root.to_path_buf()];
    let mut buffer = [0_u8; 64 * 1024];
    while let Some(directory) = pending.pop() {
        let mut entries = std::fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_unstable_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap_or(&path);
            hash_os_path(hasher, relative);
            let file_type = entry.file_type()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                hasher.update(
                    std::fs::symlink_metadata(&path)?
                        .permissions()
                        .mode()
                        .to_le_bytes(),
                );
            }
            #[cfg(not(unix))]
            hasher.update([u8::from(
                std::fs::symlink_metadata(&path)?.permissions().readonly(),
            )]);
            if file_type.is_dir() {
                hasher.update(b"d");
                pending.push(path);
            } else if file_type.is_file() {
                hasher.update(b"f");
                let mut file = std::fs::File::open(path)?;
                let mut content_hash = Sha256::new();
                loop {
                    let read = file.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    content_hash.update(&buffer[..read]);
                }
                hasher.update(content_hash.finalize());
            } else if file_type.is_symlink() {
                hasher.update(b"l");
                hash_os_path(hasher, &std::fs::read_link(path)?);
            } else {
                hasher.update(b"s");
            }
            hasher.update(b"\x1e");
        }
    }
    Ok(())
}

fn hash_os_path(hasher: &mut Sha256, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    #[cfg(not(unix))]
    {
        let value = path.to_string_lossy();
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
}

fn cpu_features_hash() -> String {
    let mut features = Vec::new();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        for (name, enabled) in [
            ("sse2", std::is_x86_feature_detected!("sse2")),
            ("sse4.2", std::is_x86_feature_detected!("sse4.2")),
            ("avx", std::is_x86_feature_detected!("avx")),
            ("avx2", std::is_x86_feature_detected!("avx2")),
            ("fma", std::is_x86_feature_detected!("fma")),
        ] {
            if enabled {
                features.push(name);
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        features.push("aarch64");
    }
    hash_records(features.iter().map(|feature| feature.as_bytes()))
}

fn hash_allowed_inputs(capabilities: &CapabilitySet) -> String {
    let records = [
        capabilities.canonical_hash(),
        "package-local-writes".into(),
        "graph-and-fingerprinted-system-reads".into(),
        "network-denied".into(),
    ];
    hash_records(records.iter().map(String::as_bytes))
}

fn hash_records<T, B>(records: T) -> String
where
    T: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    let mut hasher = Sha256::new();
    for record in records {
        let record = record.as_ref();
        hasher.update((record.len() as u64).to_le_bytes());
        hasher.update(record);
    }
    format!("sha256-{}", hex::encode(hasher.finalize()))
}

fn runtime_executable_identity(path: &Path) -> std::io::Result<String> {
    let canonical = std::fs::canonicalize(path)?;
    let metadata = std::fs::metadata(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(b"lpm-runtime-executable-v1\0");
    hash_os_path(&mut hasher, &canonical);
    hasher.update(metadata.len().to_le_bytes());
    if let Ok(modified) = metadata.modified()
        && let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH)
    {
        hasher.update(duration.as_secs().to_le_bytes());
        hasher.update(duration.subsec_nanos().to_le_bytes());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(metadata.dev().to_le_bytes());
        hasher.update(metadata.ino().to_le_bytes());
        hasher.update(metadata.ctime().to_le_bytes());
        hasher.update(metadata.ctime_nsec().to_le_bytes());
    }
    Ok(format!("sha256-{}", hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_hash_matches_the_string_records_it_replaced() {
        let environment = HashMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), "/home/builder".into()),
        ]);
        // Sorted by name, as the string records were.
        let legacy = ["HOME\0/home/builder", "PATH\0/usr/bin:/bin"];

        assert_eq!(hash_environment(&environment), hash_records(legacy));
    }

    #[cfg(unix)]
    #[test]
    fn environment_hash_distinguishes_values_that_are_not_valid_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let environment = |value: &[u8]| {
            HashMap::from([(
                std::ffi::OsString::from("BUILD_VALUE"),
                OsStr::from_bytes(value).to_os_string(),
            )])
        };

        assert_ne!(
            hash_environment(&environment(b"\xff")),
            hash_environment(&environment(b"\xfe"))
        );
    }
    use std::collections::HashMap;

    #[cfg(unix)]
    fn scriptable_package(name: &str, command: &str) -> ScriptablePackage {
        ScriptablePackage {
            instance_id: None,
            name: name.into(),
            version: "1.0.0".into(),
            integrity: None,
            wrapper_id: None,
            store_path: PathBuf::new(),
            pristine_path: PathBuf::new(),
            source_integrity: "sha512-source".into(),
            graph_key_digest: Some("a".repeat(64)),
            scripts: [("postinstall".into(), command.into())]
                .into_iter()
                .collect(),
            is_built: false,
            build_marker_key: None,
            is_trusted: true,
            trust_reason: super::super::trust::TrustReason::StrictBinding,
            is_exclusively_optional: false,
        }
    }

    fn graph_lockfile(
        left_dependencies: &[&str],
        right_dependencies: &[&str],
    ) -> lpm_lockfile::Lockfile {
        let mut lockfile = lpm_lockfile::Lockfile::new();
        for (name, dependencies) in [
            ("root", vec!["left@1.0.0", "right@1.0.0"]),
            ("left", left_dependencies.to_vec()),
            ("right", right_dependencies.to_vec()),
            ("leaf", Vec::new()),
        ] {
            lockfile.add_package(lpm_lockfile::LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: name.into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
                integrity: Some(format!("sha512-{name}")),
                dependencies: dependencies.into_iter().map(str::to_owned).collect(),
                ..Default::default()
            });
        }
        lockfile
    }

    fn write_link_meta(link_dir: &Path, package_name: &str) -> String {
        let inputs = lpm_store::v2::GraphKeyInputs::new(
            package_name,
            "1.0.0",
            lpm_store::v2::PlatformTuple::current(),
            lpm_store::v2::LinkerModeTag::Isolated,
        );
        let key = lpm_store::v2::GraphKey::derive(&inputs);
        let metadata = lpm_store::v2::LinkMeta::new(
            &key,
            "sha512-source",
            "objects/sha512-source",
            Vec::new(),
            std::sync::Arc::new(lpm_store::v2::LinkMetaPlatform {
                os: std::env::consts::OS.into(),
                cpu: std::env::consts::ARCH.into(),
                libc: None,
            }),
        );
        metadata.write_to(link_dir).unwrap();
        metadata.graph_key_digest_hex
    }

    #[test]
    fn build_environment_hash_changes_with_custom_values() {
        let mut first = HashMap::new();
        first.insert("UNRELATED".into(), "one".into());
        let mut second = HashMap::new();
        second.insert("UNRELATED".into(), "two".into());
        assert_ne!(hash_environment(&first), hash_environment(&second));
    }

    #[test]
    fn build_environment_hash_changes_with_compiler_flags() {
        let mut first = HashMap::new();
        first.insert("CFLAGS".into(), "-O2".into());
        let mut second = HashMap::new();
        second.insert("CFLAGS".into(), "-O3".into());
        assert_ne!(hash_environment(&first), hash_environment(&second));
    }

    #[test]
    fn runtime_only_key_namespace_invalidates_pre_hardening_artifacts() {
        fn derive(toolchain_hash: &str) -> BuildCacheKey {
            BuildCacheKey::derive(&BuildKeyInputs {
                source_integrity: "sha512-source".into(),
                graph_key_digest: "graph".into(),
                dependency_closure_hash: "closure".into(),
                scripts: vec![BuildScriptFingerprint {
                    phase: "postinstall".into(),
                    command: "node install.js".into(),
                }],
                platform: BuildPlatformFingerprint {
                    os: "linux".into(),
                    architecture: "x86_64".into(),
                    libc: "glibc".into(),
                    cpu_features_hash: "cpu".into(),
                },
                runtime: BuildRuntimeFingerprint {
                    runtime: "node".into(),
                    version: "22.0.0".into(),
                    modules_abi: "127".into(),
                    napi: "10".into(),
                    engine: "v8".into(),
                    executable_hash: "node".into(),
                },
                sandbox: BuildSandboxFingerprint {
                    mode: "enforce".into(),
                    posture: "strict".into(),
                    network_denied: true,
                    environment_scrubbed: true,
                    allowed_inputs_hash: "inputs".into(),
                },
                environment_hash: "environment".into(),
                toolchain_hash: toolchain_hash.into(),
            })
        }

        let pre_hardening = derive("runtime-and-dependency-graph-v1");
        let current = derive(RUNTIME_ONLY_TOOLCHAIN_FINGERPRINT);

        assert_ne!(current, pre_hardening);
    }

    #[test]
    fn build_marker_reader_accepts_only_cache_key_shape() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join(".lpm-built");
        let key = "a".repeat(64);
        std::fs::write(&marker, &key).unwrap();

        assert_eq!(
            read_build_marker(&marker).unwrap(),
            BuildMarkerState::Present {
                key: Some(key),
                v2: None,
            }
        );
    }

    #[test]
    fn build_marker_reader_preserves_legacy_empty_marker_as_unkeyed() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join(".lpm-built");
        std::fs::write(&marker, b"").unwrap();
        assert_eq!(
            read_build_marker(&marker).unwrap(),
            BuildMarkerState::Present {
                key: None,
                v2: None,
            }
        );
    }

    #[test]
    fn build_marker_v2_invalidates_on_node_abi_arch_or_native_output_change() {
        let temp = tempfile::tempdir().unwrap();
        let pkg_dir = temp.path().join("pkg");
        let release_dir = pkg_dir.join("build").join("Release");
        std::fs::create_dir_all(&release_dir).unwrap();
        let addon = release_dir.join("addon.node");
        std::fs::write(&addon, b"native-binary-v1").unwrap();

        let script_hash = format!("sha256-{}", "b".repeat(64));
        let mut scripts = HashMap::new();
        scripts.insert("install".to_string(), "node-gyp rebuild".to_string());

        let node24 = RuntimeAbiContext {
            node_abi: "137".to_string(),
            arch: "arm64".to_string(),
        };
        let node22 = RuntimeAbiContext {
            node_abi: "127".to_string(),
            arch: "arm64".to_string(),
        };
        let node24_x64 = RuntimeAbiContext {
            node_abi: "137".to_string(),
            arch: "x64".to_string(),
        };

        let outputs = collect_native_outputs(&pkg_dir);
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].rel_path, "build/Release/addon.node");

        let marker = pkg_dir.join(".lpm-built");
        write_build_marker_v2(&marker, None, Some(&script_hash), Some(&node24), &outputs).unwrap();
        let state = read_build_marker(&marker).unwrap();

        assert!(marker_matches_current_build(
            &state,
            &pkg_dir,
            "better-sqlite3",
            &scripts,
            Some(&script_hash),
            || Some(&node24),
        ));
        assert!(
            !marker_matches_current_build(
                &state,
                &pkg_dir,
                "better-sqlite3",
                &scripts,
                Some(&script_hash),
                || Some(&node22),
            ),
            "changing Node ABI from 137 to 127 must invalidate v2 build marker"
        );
        assert!(
            !marker_matches_current_build(
                &state,
                &pkg_dir,
                "better-sqlite3",
                &scripts,
                Some(&script_hash),
                || Some(&node24_x64),
            ),
            "changing CPU arch must invalidate v2 build marker"
        );

        // Overwriting the .node output (e.g. electron-rebuild) must invalidate the marker.
        std::fs::write(&addon, b"electron-rebuilt-binary-different-size").unwrap();
        assert!(
            !marker_matches_current_build(
                &state,
                &pkg_dir,
                "better-sqlite3",
                &scripts,
                Some(&script_hash),
                || Some(&node24),
            ),
            "modifying a tracked .node output must invalidate v2 build marker"
        );

        // Removing the .node output must also invalidate the marker.
        std::fs::remove_file(&addon).unwrap();
        assert!(
            !marker_matches_current_build(
                &state,
                &pkg_dir,
                "better-sqlite3",
                &scripts,
                Some(&script_hash),
                || Some(&node24),
            ),
            "deleting a tracked .node output must invalidate v2 build marker"
        );
    }

    #[test]
    fn build_marker_v2_keeps_pure_js_across_abi_switches_tolerates_mtime_shift_and_rejects_traversal()
     {
        let temp = tempfile::tempdir().unwrap();
        let js_pkg = temp.path().join("js-pkg");
        std::fs::create_dir_all(&js_pkg).unwrap();
        let script_hash = format!("sha256-{}", "c".repeat(64));
        let mut js_scripts = HashMap::new();
        js_scripts.insert("postinstall".to_string(), "node setup.js".to_string());
        let node22 = RuntimeAbiContext {
            node_abi: "127".to_string(),
            arch: "arm64".to_string(),
        };
        let node24 = RuntimeAbiContext {
            node_abi: "137".to_string(),
            arch: "arm64".to_string(),
        };
        let js_marker = js_pkg.join(".lpm-built");
        write_build_marker_v2(&js_marker, None, Some(&script_hash), Some(&node22), &[]).unwrap();
        let js_state = read_build_marker(&js_marker).unwrap();
        assert!(
            marker_matches_current_build(
                &js_state,
                &js_pkg,
                "js-pkg",
                &js_scripts,
                Some(&script_hash),
                || Some(&node24),
            ),
            "pure-JS postinstall without native outputs must stay valid across Node ABI changes"
        );

        // Mtime shift with identical content SHA-256 must stay valid.
        let native_pkg = temp.path().join("native-pkg");
        let rel_dir = native_pkg.join("build");
        std::fs::create_dir_all(&rel_dir).unwrap();
        let addon = rel_dir.join("mod.node");
        std::fs::write(&addon, b"identical-addon-bytes").unwrap();
        let mut outputs = collect_native_outputs(&native_pkg);
        assert_eq!(outputs.len(), 1);
        outputs[0].mtime_ns = outputs[0].mtime_ns.saturating_sub(500);
        assert!(
            native_outputs_match_disk(&native_pkg, &outputs),
            "matching size + sha256 must tolerate nanosecond mtime truncation"
        );

        // Traversal and oversized native_outputs arrays must fail closed on read.
        let bad_marker = temp.path().join(".lpm-built-bad");
        std::fs::write(
            &bad_marker,
            format!(
                r#"{{"v":2,"script_hash":"{script_hash}","native_outputs":[{{"rel_path":"../escape.node","size":1,"mtime_ns":0}}]}}"#
            ),
        )
        .unwrap();
        assert!(read_build_marker(&bad_marker).is_err());

        let too_many: Vec<_> = (0..=MAX_NATIVE_OUTPUT_STAMPS)
            .map(|i| NativeOutputStamp {
                rel_path: format!("a{i}.node"),
                size: 1,
                mtime_ns: 0,
                sha256: None,
            })
            .collect();
        let raw_too_many = serde_json::to_string(&BuildMarkerV2 {
            v: 2,
            key: None,
            script_hash: Some(script_hash),
            node_abi: None,
            arch: None,
            native_outputs: too_many,
        })
        .unwrap();
        std::fs::write(&bad_marker, raw_too_many).unwrap();
        assert!(read_build_marker(&bad_marker).is_err());
    }

    #[test]
    fn build_marker_reader_rejects_corrupt_key() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join(".lpm-built");
        std::fs::write(&marker, "G".repeat(64)).unwrap();
        assert!(read_build_marker(&marker).is_err());
    }

    #[test]
    fn failed_build_marker_commit_cannot_leave_a_marker_that_suppresses_retry() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join(".lpm-built");
        let key = "a".repeat(64);

        let error = write_build_marker_with(&marker, Some(&key), |path, content| {
            std::fs::write(path, content)?;
            Err(std::io::Error::other("injected parent sync failure"))
        })
        .unwrap_err();

        assert_eq!(error.to_string(), "injected parent sync failure");
        assert_eq!(
            read_build_marker(&marker).unwrap(),
            BuildMarkerState::Absent
        );
    }

    #[test]
    fn node_gyp_hash_changes_when_version_header_changes() {
        let temp = tempfile::tempdir().unwrap();
        let node_gyp = temp.path().join(".node-gyp");
        let headers = node_gyp.join("22.0.0/include/node");
        std::fs::create_dir_all(&headers).unwrap();
        std::fs::write(headers.join("node_version.h"), b"first").unwrap();
        let mut first = Sha256::new();
        hash_node_gyp_state(&node_gyp, &mut first).unwrap();

        std::fs::write(headers.join("node_version.h"), b"second").unwrap();
        let mut second = Sha256::new();
        hash_node_gyp_state(&node_gyp, &mut second).unwrap();

        assert_ne!(first.finalize(), second.finalize());
    }

    #[test]
    fn host_package_state_hash_changes_when_installed_state_changes() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("status");
        std::fs::write(&state, b"Version: 1\n").unwrap();
        let mut first = Sha256::new();
        hash_host_package_state(&[state.as_path()], &mut first).unwrap();

        std::fs::write(&state, b"Version: 2\n").unwrap();
        let mut second = Sha256::new();
        hash_host_package_state(&[state.as_path()], &mut second).unwrap();

        assert_ne!(first.finalize(), second.finalize());
    }

    #[test]
    #[cfg(unix)]
    fn persisted_toolchain_snapshot_skips_unchanged_trusted_probe() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let host_bin = temp.path().join("host-bin");
        let home = temp.path().join("home");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&host_bin).unwrap();
        std::fs::create_dir(&home).unwrap();
        let marker = temp.path().join("cmake-probes");
        let cmake = host_bin.join("cmake");
        std::fs::write(
            &cmake,
            format!(
                "#!/bin/sh\nprintf 'probe\\n' >> '{}'\necho cmake-one\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cmake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let environment = HashMap::from([
            ("PATH".into(), host_bin.as_os_str().to_owned()),
            ("HOME".into(), home.as_os_str().to_owned()),
        ]);
        let cache = ToolchainFingerprintCache::for_test(temp.path().join("cache"));

        let first =
            hash_toolchain_cached(&environment, &environment, &project, Some(&cache)).unwrap();
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "probe\n");
        let second =
            hash_toolchain_cached(&environment, &environment, &project, Some(&cache)).unwrap();

        assert_eq!(first, second);
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "probe\n");
    }

    #[test]
    fn homebrew_state_hash_changes_when_install_receipt_changes() {
        let temp = tempfile::tempdir().unwrap();
        let version = temp.path().join("example/1.0.0");
        std::fs::create_dir_all(&version).unwrap();
        std::fs::write(
            version.join("INSTALL_RECEIPT.json"),
            b"{\"source\":\"first\"}",
        )
        .unwrap();
        let mut first = Sha256::new();
        hash_homebrew_state(temp.path(), &mut first).unwrap();

        std::fs::write(
            version.join("INSTALL_RECEIPT.json"),
            b"{\"source\":\"second\"}",
        )
        .unwrap();
        let mut second = Sha256::new();
        hash_homebrew_state(temp.path(), &mut second).unwrap();

        assert_ne!(first.finalize(), second.finalize());
    }

    #[test]
    #[cfg(unix)]
    fn toolchain_hash_tracks_project_cmake_without_executing_it() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let bin = project.join("node_modules/.bin");
        std::fs::create_dir_all(&bin).unwrap();
        let cmake = bin.join("cmake");
        let marker = temp.path().join("executed");
        std::fs::write(
            &cmake,
            format!("#!/bin/sh\n: > '{}'\necho cmake-one\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&cmake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let build_environment = HashMap::from([
            ("PATH".into(), bin.as_os_str().to_owned()),
            ("HOME".into(), temp.path().as_os_str().to_owned()),
        ]);
        let trusted_environment = trusted_toolchain_environment(&build_environment, &project);
        let first = hash_toolchain(&trusted_environment, &build_environment, &project).unwrap();
        assert!(!marker.exists());

        std::fs::write(
            &cmake,
            format!("#!/bin/sh\n: > '{}'\necho cmake-two\n", marker.display()),
        )
        .unwrap();
        let second = hash_toolchain(&trusted_environment, &build_environment, &project).unwrap();

        assert_ne!(first, second);
        assert!(!marker.exists());
    }

    #[test]
    #[cfg(unix)]
    fn toolchain_probe_timeout_bounds_stalled_executable() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let bin = temp.path().join("host-bin");
        std::fs::create_dir(&bin).unwrap();
        let cmake = bin.join("cmake");
        std::fs::write(&cmake, "#!/bin/sh\n/bin/sleep 5\n").unwrap();
        std::fs::set_permissions(&cmake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let environment = HashMap::from([
            ("PATH".into(), bin.as_os_str().to_owned()),
            ("HOME".into(), temp.path().as_os_str().to_owned()),
        ]);

        let started = std::time::Instant::now();
        hash_toolchain(&environment, &environment, &project).unwrap();

        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    #[cfg(unix)]
    fn toolchain_probe_timeout_kills_descendant_holding_output_pipe() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let probe = temp.path().join("probe");
        std::fs::write(&probe, "#!/bin/sh\n(/bin/sleep 5) &\necho ready\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let started = std::time::Instant::now();
        let output = run_bounded_toolchain_probe(&probe, &[], &HashMap::new());

        assert!(output.is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    #[cfg(unix)]
    fn trusted_proxy_executes_with_symlink_invocation_name() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let bin = temp.path().join("host-bin");
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&bin).unwrap();
        let manager = bin.join("multicall");
        std::fs::write(&manager, "#!/bin/sh\necho \"${0##*/}\"\n").unwrap();
        std::fs::set_permissions(&manager, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&manager, bin.join("rustc")).unwrap();
        let environment = HashMap::from([("PATH".into(), bin.as_os_str().to_owned())]);
        let executable = resolve_trusted_executable("rustc", &environment, &project).unwrap();

        let output =
            run_bounded_toolchain_probe(&executable.invocation_path, &[], &environment).unwrap();

        assert_eq!(
            String::from_utf8(output.stdout.retained).unwrap().trim(),
            "rustc"
        );
    }

    #[test]
    #[cfg(unix)]
    fn toolchain_probe_runs_from_neutral_directory() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let probe = temp.path().join("probe");
        std::fs::write(&probe, "#!/bin/sh\npwd\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let output = run_bounded_toolchain_probe(&probe, &[], &HashMap::new()).unwrap();

        assert_eq!(
            String::from_utf8(output.stdout.retained).unwrap().trim(),
            "/"
        );
    }

    /// A runtime-only native build of `esbuild` whose key the build cache
    /// can compute, with a project `node` shadowing the trusted runtime when
    /// `project_node` is set.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn esbuild_key_fixture(
        temp: &Path,
        project_node: bool,
    ) -> (BuildCacheInvocation, ScriptablePackage, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let project = temp.join("project");
        let project_bin = project.join("node_modules/.bin");
        let trusted_bin = temp.join("trusted-bin");
        let link_dir = temp.join("links/esbuild");
        let package_dir = link_dir.join("node_modules/esbuild");
        std::fs::create_dir_all(&project_bin).unwrap();
        std::fs::create_dir(&trusted_bin).unwrap();
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(project_bin.join("node"), b"project node").unwrap();
        std::fs::write(trusted_bin.join("node"), b"trusted node").unwrap();
        std::fs::set_permissions(
            project_bin.join("node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(
            trusted_bin.join("node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let graph_key_digest = write_link_meta(&link_dir, "esbuild");
        let platform = PlatformTuple::current();
        let trusted_environment =
            HashMap::from([("PATH".into(), trusted_bin.as_os_str().to_owned())]);
        let invocation = BuildCacheInvocation {
            dependency_closure_index: LockfileClosureIndex::from_lockfile(
                &lpm_lockfile::Lockfile::new(),
            ),
            platform: BuildPlatformFingerprint {
                os: platform.os,
                architecture: platform.cpu,
                libc: platform.libc.unwrap_or_default(),
                cpu_features_hash: "cpu".into(),
            },
            runtime: BuildRuntimeFingerprint {
                runtime: "node".into(),
                version: "22.0.0".into(),
                modules_abi: "127".into(),
                napi: "10".into(),
                engine: "v8".into(),
                executable_hash: "trusted-node".into(),
            },
            sandbox: BuildSandboxFingerprint {
                mode: "enforce".into(),
                posture: "strict".into(),
                network_denied: true,
                environment_scrubbed: true,
                allowed_inputs_hash: "inputs".into(),
            },
            environment: trusted_environment.clone(),
            trusted_toolchain_environment: trusted_environment,
            project_dir: project.clone(),
            toolchain_cache: None,
            native_toolchain_hash: OnceLock::new(),
            dependency_input_hashes: Mutex::new(HashMap::new()),
        };
        let mut package = scriptable_package("esbuild", "node install.js");
        package.store_path = package_dir;
        package.graph_key_digest = Some(graph_key_digest);
        if !project_node {
            std::fs::remove_file(project_bin.join("node")).unwrap();
        }
        (invocation, package, project)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn esbuild_key(
        invocation: &BuildCacheInvocation,
        package: &ScriptablePackage,
        project: &Path,
        workspace_read_dirs: Vec<lpm_sandbox::WorkspaceReadDir>,
    ) -> Option<BuildCacheKey> {
        let mut tools = LifecycleTools::prepare(
            project,
            None,
            project,
            project,
            super::super::lifecycle_tools::ToolScope::Dependencies,
            None,
            &Default::default(),
            None,
        )
        .unwrap();
        tools.workspace_read_dirs = workspace_read_dirs;
        build_key_for_package(invocation, package, project, &tools, project)
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn runtime_only_key_is_rejected_when_project_node_shadows_trusted_runtime() {
        let temp = tempfile::tempdir().unwrap();
        let (invocation, package, project) = esbuild_key_fixture(temp.path(), true);

        assert!(esbuild_key(&invocation, &package, &project, Vec::new()).is_none());
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn a_package_depending_on_a_linked_workspace_folder_bypasses_the_build_cache() {
        let temp = tempfile::tempdir().unwrap();
        let (invocation, package, project) = esbuild_key_fixture(temp.path(), false);
        assert!(
            esbuild_key(&invocation, &package, &project, Vec::new()).is_some(),
            "the fixture's build is cacheable on its own"
        );

        let member = lpm_sandbox::WorkspaceReadDir {
            dir: temp.path().join("packages/helper"),
            excluded: Vec::new(),
            names_checked_below: temp.path().join("packages/helper"),
        };

        assert!(esbuild_key(&invocation, &package, &project, vec![member]).is_none());
    }

    #[test]
    fn toolchain_probe_reader_discards_output_beyond_limit() {
        let input = vec![b'x'; 1024 * 1024];

        let output = read_bounded_probe_stream(std::io::Cursor::new(input));

        assert!(output.len() <= 64 * 1024);
        assert_eq!(output.total_bytes, 1024 * 1024);
    }

    #[test]
    fn toolchain_probe_scheduler_limits_active_jobs() {
        use std::sync::Arc;

        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let outputs = run_indexed_jobs_bounded(24, TOOLCHAIN_PROBE_CONCURRENCY, |_| {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            maximum.fetch_max(current, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            active.fetch_sub(1, Ordering::SeqCst);
        });

        assert!(outputs.iter().all(Option::is_some));
        assert_eq!(maximum.load(Ordering::SeqCst), TOOLCHAIN_PROBE_CONCURRENCY);
    }

    #[test]
    fn toolchain_probe_environment_excludes_code_injection_variables() {
        let trusted = HashMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            (
                "NODE_OPTIONS".into(),
                "--require=/project/payload.js".into(),
            ),
            ("LD_PRELOAD".into(), "/project/payload.so".into()),
            (
                "DYLD_INSERT_LIBRARIES".into(),
                "/project/payload.dylib".into(),
            ),
        ]);

        let probe = toolchain_probe_environment(&trusted);

        assert_eq!(
            probe
                .get(OsStr::new("PATH"))
                .and_then(|value| value.to_str()),
            Some("/usr/bin:/bin")
        );
        assert!(!probe.contains_key(OsStr::new("NODE_OPTIONS")));
        assert!(!probe.contains_key(OsStr::new("LD_PRELOAD")));
        assert!(!probe.contains_key(OsStr::new("DYLD_INSERT_LIBRARIES")));
    }

    #[test]
    fn a_probe_is_told_where_windows_is_by_windows_alone() {
        let trusted = HashMap::from([
            ("Path".into(), r"C:\Tools".into()),
            ("SYSTEMROOT".into(), r"C:\Elsewhere".into()),
            ("windir".into(), r"C:\Elsewhere".into()),
        ]);

        let probe = toolchain_probe_environment(&trusted);

        let told: Vec<_> = probe
            .iter()
            .filter(|(name, _)| {
                ["SystemRoot", "windir"]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
            })
            .collect();
        assert_eq!(told.len(), if cfg!(windows) { 2 } else { 0 });
        assert!(told.iter().all(|(_, value)| *value != r"C:\Elsewhere"));
    }

    #[test]
    #[cfg(unix)]
    fn invoked_tool_hash_changes_when_cmake_js_executable_changes() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let cmake_js = bin.join("cmake-js");
        std::fs::write(&cmake_js, "#!/bin/sh\necho cmake-js-one\n").unwrap();
        std::fs::set_permissions(&cmake_js, std::fs::Permissions::from_mode(0o755)).unwrap();
        let environment = HashMap::from([("PATH".into(), bin.as_os_str().to_owned())]);
        let package = scriptable_package("fixture", "cmake-js compile");
        let first = hash_invoked_build_executables(&package, &environment, None);

        std::fs::write(&cmake_js, "#!/bin/sh\necho cmake-js-two\n").unwrap();
        let second = hash_invoked_build_executables(&package, &environment, None);

        assert_ne!(first, second);
    }

    #[test]
    fn lockfile_graph_hash_changes_when_dependency_edge_is_rewired() {
        let first = graph_lockfile(&["leaf@1.0.0"], &[]);
        let second = graph_lockfile(&[], &["leaf@1.0.0"]);

        assert_ne!(hash_lockfile_graph(&first), hash_lockfile_graph(&second));
    }

    #[test]
    fn lockfile_graph_hash_changes_when_patch_identity_changes() {
        let mut first = graph_lockfile(&["leaf@1.0.0"], &[]);
        first.patches.insert(
            "leaf@1.0.0".into(),
            lpm_lockfile::LockfilePatch {
                path: "patches/leaf.patch".into(),
                sha256: "sha256-first".into(),
                original_integrity: Some("sha512-leaf".into()),
                applied: Default::default(),
            },
        );
        let mut second = first.clone();
        second.patches.get_mut("leaf@1.0.0").unwrap().sha256 = "sha256-second".into();

        assert_ne!(hash_lockfile_graph(&first), hash_lockfile_graph(&second));
    }

    #[test]
    fn build_cache_scratch_path_is_stable_for_one_link_entry() {
        let temp = tempfile::tempdir().unwrap();
        let link_dir = temp.path().join("links/example");
        let package_dir = link_dir.join("node_modules/example");
        std::fs::create_dir_all(&package_dir).unwrap();
        let digest = write_link_meta(&link_dir, "example");

        let first_path = {
            let scratch = BuildCacheScratch::create(&package_dir, &digest).unwrap();
            scratch.path().to_path_buf()
        };
        let second_path = {
            let scratch = BuildCacheScratch::create(&package_dir, &digest).unwrap();
            scratch.path().to_path_buf()
        };

        assert_eq!(first_path, second_path);
    }

    #[test]
    fn build_cache_scratch_supports_scoped_package_path() {
        let temp = tempfile::tempdir().unwrap();
        let link_dir = temp.path().join("links/scoped");
        let package_dir = link_dir.join("node_modules/@scope/example");
        std::fs::create_dir_all(&package_dir).unwrap();
        let digest = write_link_meta(&link_dir, "@scope/example");

        let scratch = BuildCacheScratch::create(&package_dir, &digest).unwrap();

        assert_eq!(scratch.path(), link_dir.join(".lpm-build-tmp"));
    }

    #[test]
    fn graph_identity_discovery_supports_scoped_package_path() {
        let temp = tempfile::tempdir().unwrap();
        let link_dir = temp.path().join("links/scoped");
        let package_dir = link_dir.join("node_modules/@scope/example");
        std::fs::create_dir_all(&package_dir).unwrap();
        let digest = write_link_meta(&link_dir, "@scope/example");

        assert_eq!(read_v2_graph_key_digest(&package_dir), Some(digest));
    }

    #[test]
    fn build_cache_scratch_rejects_package_controlled_sidecar() {
        let temp = tempfile::tempdir().unwrap();
        let package_dir = temp.path().join("links/example/node_modules/example");
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(package_dir.join(lpm_store::v2::LINK_META_FILENAME), b"{}").unwrap();

        assert!(BuildCacheScratch::create(&package_dir, &"a".repeat(64)).is_err());
        assert!(!package_dir.join(".lpm-build-tmp").exists());
    }

    #[test]
    #[cfg(unix)]
    fn build_cache_scratch_replaces_symlink_without_touching_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let link_dir = temp.path().join("links/example");
        let package_dir = link_dir.join("node_modules/example");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"keep").unwrap();
        let digest = write_link_meta(&link_dir, "example");
        symlink(&outside, link_dir.join(".lpm-build-tmp")).unwrap();

        let scratch = BuildCacheScratch::create(&package_dir, &digest).unwrap();

        assert!(outside.join("sentinel").is_file());
        assert_ne!(std::fs::canonicalize(scratch.path()).unwrap(), outside);
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn native_build_detection_ignores_shell_comments() {
        let package = scriptable_package("fixture", "node build.js # node-gyp rebuild");

        assert!(!is_cacheable_native_build(&package));
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn native_build_detection_ignores_argument_text() {
        let package = scriptable_package("fixture", "node build.js node-gyp");

        assert!(!is_cacheable_native_build(&package));
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn native_build_detection_recognizes_package_specific_esbuild_installer() {
        let package = scriptable_package("esbuild", "node install.js");

        assert!(is_cacheable_native_build(&package));
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn native_build_detection_recognizes_compound_fallback_command_position() {
        let package = scriptable_package("fixture", "prebuild-install || node-gyp rebuild");

        assert!(is_cacheable_native_build(&package));
    }
    #[test]
    fn dependency_tree_hash_frames_files_unambiguously() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        std::fs::write(first.path().join("a"), b"X").unwrap();
        std::fs::write(first.path().join("b"), b"Y").unwrap();
        let mut merged = b"X\x1e".to_vec();
        merged.extend_from_slice(&1_u64.to_le_bytes());
        merged.extend_from_slice(b"bfY");
        std::fs::write(second.path().join("a"), merged).unwrap();
        let hash = |path: &Path| {
            let mut hasher = Sha256::new();
            hash_directory_tree(path, &mut hasher).unwrap();
            hasher.finalize()
        };
        assert_ne!(hash(first.path()), hash(second.path()));
    }

    #[cfg(unix)]
    #[test]
    fn dependency_tree_hash_tracks_executable_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let helper = root.path().join("helper.sh");
        std::fs::write(&helper, b"#!/bin/sh\nexit 0\n").unwrap();
        let hash = || {
            let mut hasher = Sha256::new();
            hash_directory_tree(root.path(), &mut hasher).unwrap();
            hasher.finalize()
        };
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let first = hash();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(first, hash());
    }

    #[cfg(unix)]
    #[test]
    fn package_dependency_closure_hash_ignores_unrelated_lockfile_packages_and_patches() {
        let mut base = lpm_lockfile::Lockfile::new();
        let esbuild_id =
            lpm_common::PackageInstanceId::derive("esbuild", "1.0.0", "registry", "esbuild");
        let helper_id =
            lpm_common::PackageInstanceId::derive("helper", "1.0.0", "registry", "esbuild>helper");
        let unrelated_id =
            lpm_common::PackageInstanceId::derive("unrelated", "2.0.0", "registry", "unrelated");

        base.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(esbuild_id),
            dependency_targets: std::collections::BTreeMap::from([("helper".into(), helper_id)]),
            peer_targets: std::collections::BTreeMap::new(),
            name: "esbuild".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-esbuild".into()),
            dependencies: vec!["helper@1.0.0".into()],
            ..Default::default()
        });
        base.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(helper_id),
            name: "helper".into(),
            version: "1.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-helper-v1".into()),
            ..Default::default()
        });

        let mut pkg = scriptable_package("esbuild", "node install.js");
        pkg.instance_id = Some(esbuild_id);
        pkg.integrity = Some("sha512-esbuild".into());

        let base_hash = LockfileClosureIndex::from_lockfile(&base).hash_for_package(&pkg);

        // Adding an unrelated package and an unrelated patch must not perturb esbuild's closure hash.
        let mut with_unrelated = base.clone();
        with_unrelated.add_package(lpm_lockfile::LockedPackage {
            instance_id: Some(unrelated_id),
            name: "unrelated".into(),
            version: "2.0.0".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-unrelated".into()),
            ..Default::default()
        });
        with_unrelated.patches.insert(
            "unrelated@2.0.0".into(),
            lpm_lockfile::LockfilePatch {
                path: "patches/unrelated.patch".into(),
                sha256: "sha256-unrelated".into(),
                original_integrity: Some("sha512-unrelated".into()),
                applied: Default::default(),
            },
        );
        assert_eq!(
            base_hash,
            LockfileClosureIndex::from_lockfile(&with_unrelated).hash_for_package(&pkg),
            "unrelated dependency or patch must not invalidate native package closure hash"
        );

        // Patching or modifying a dependency inside esbuild's closure MUST change the hash.
        let mut with_dep_patch = with_unrelated.clone();
        with_dep_patch.patches.insert(
            "helper@1.0.0".into(),
            lpm_lockfile::LockfilePatch {
                path: "patches/helper.patch".into(),
                sha256: "sha256-helper".into(),
                original_integrity: Some("sha512-helper-v1".into()),
                applied: Default::default(),
            },
        );
        assert_ne!(
            base_hash,
            LockfileClosureIndex::from_lockfile(&with_dep_patch).hash_for_package(&pkg),
            "patch on a transitive dependency must invalidate native package closure hash"
        );
    }

    #[cfg(unix)]
    #[test]
    fn selective_directory_invalidation_keeps_untouched_dependency_hashes_cached() {
        let temp = tempfile::tempdir().unwrap();
        let kept_dir = temp.path().join("kept");
        let mutated_dir = temp.path().join("mutated");
        std::fs::create_dir(&kept_dir).unwrap();
        std::fs::create_dir(&mutated_dir).unwrap();
        std::fs::write(kept_dir.join("index.js"), b"kept-v1").unwrap();
        std::fs::write(mutated_dir.join("index.js"), b"mutated-v1").unwrap();

        let platform = PlatformTuple::current();
        let invocation = BuildCacheInvocation {
            dependency_closure_index: LockfileClosureIndex::from_lockfile(
                &lpm_lockfile::Lockfile::new(),
            ),
            platform: BuildPlatformFingerprint {
                os: platform.os,
                architecture: platform.cpu,
                libc: platform.libc.unwrap_or_default(),
                cpu_features_hash: "cpu".into(),
            },
            runtime: BuildRuntimeFingerprint {
                runtime: "node".into(),
                version: "22.0.0".into(),
                modules_abi: "127".into(),
                napi: "10".into(),
                engine: "v8".into(),
                executable_hash: "node".into(),
            },
            sandbox: BuildSandboxFingerprint {
                mode: "enforce".into(),
                posture: "strict".into(),
                network_denied: true,
                environment_scrubbed: true,
                allowed_inputs_hash: "inputs".into(),
            },
            environment: HashMap::new(),
            trusted_toolchain_environment: HashMap::new(),
            project_dir: temp.path().to_path_buf(),
            toolchain_cache: None,
            native_toolchain_hash: OnceLock::new(),
            dependency_input_hashes: Mutex::new(HashMap::new()),
        };

        let kept_first = cached_dependency_input_hash(&invocation, &kept_dir).unwrap();
        let mutated_first = cached_dependency_input_hash(&invocation, &mutated_dir).unwrap();

        // Modify both directories on disk, then invalidate ONLY mutated_dir.
        std::fs::write(kept_dir.join("index.js"), b"kept-v2").unwrap();
        std::fs::write(mutated_dir.join("index.js"), b"mutated-v2").unwrap();
        invocation.invalidate_directories([mutated_dir.clone()]);

        assert_eq!(
            cached_dependency_input_hash(&invocation, &kept_dir).unwrap(),
            kept_first,
            "untouched directory must remain cached across layers"
        );
        assert_ne!(
            cached_dependency_input_hash(&invocation, &mutated_dir).unwrap(),
            mutated_first,
            "invalidated directory must be re-hashed on next layer"
        );
    }

    #[test]
    fn build_cache_key_separates_electron_and_cross_target_abi_environment_variables() {
        let base_runtime = BuildRuntimeFingerprint {
            runtime: "node".into(),
            version: "22.11.0".into(),
            modules_abi: "127".into(),
            napi: "10".into(),
            engine: "12.4".into(),
            executable_hash: "node-exec".into(),
        };
        let base_platform = BuildPlatformFingerprint {
            os: "darwin".into(),
            architecture: "arm64".into(),
            libc: String::new(),
            cpu_features_hash: "cpu".into(),
        };

        let mut plain_runtime = base_runtime.clone();
        let mut plain_platform = base_platform.clone();
        apply_abi_target_env_overrides(&HashMap::new(), &mut plain_runtime, &mut plain_platform);
        assert_eq!(plain_runtime.runtime, "node");
        assert_eq!(plain_platform.architecture, "arm64");

        let mut electron_env: super::super::sandbox_env::ChildEnvironment = HashMap::new();
        electron_env.insert("npm_config_runtime".into(), "electron".into());
        electron_env.insert("npm_config_target".into(), "33.2.0".into());
        electron_env.insert("npm_config_arch".into(), "x64".into());
        let mut electron_runtime = base_runtime.clone();
        let mut electron_platform = base_platform.clone();
        apply_abi_target_env_overrides(
            &electron_env,
            &mut electron_runtime,
            &mut electron_platform,
        );
        assert_ne!(electron_runtime.runtime, plain_runtime.runtime);
        assert_eq!(electron_platform.architecture, "x64");

        let mut electron_v34_env = electron_env.clone();
        electron_v34_env.insert("npm_config_target".into(), "34.0.0".into());
        let mut electron_v34_runtime = base_runtime;
        let mut electron_v34_platform = base_platform;
        apply_abi_target_env_overrides(
            &electron_v34_env,
            &mut electron_v34_runtime,
            &mut electron_v34_platform,
        );
        assert_ne!(electron_v34_runtime.runtime, electron_runtime.runtime);
    }

    #[test]
    fn build_cache_runtime_disk_snapshot_round_trips_probed_platform_and_invalidates_on_identity_change()
     {
        let cache_dir = tempfile::tempdir().unwrap();
        let probed = ProbedNodeRuntime {
            runtime: BuildRuntimeFingerprint {
                runtime: "node".into(),
                version: "22.11.0".into(),
                modules_abi: "127".into(),
                napi: "10".into(),
                engine: "12.4".into(),
                executable_hash: "exec-hash-x64".into(),
            },
            platform: BuildPlatformFingerprint {
                os: "darwin".into(),
                architecture: "x64".into(),
                libc: String::new(),
                cpu_features_hash: cpu_features_hash(),
            },
        };
        write_cached_node_runtime(
            cache_dir.path(),
            "id-x64-v1",
            "aarch64:true:x86_64:-",
            &probed,
        );

        let hit = read_cached_node_runtime(cache_dir.path(), "id-x64-v1", "aarch64:true:x86_64:-")
            .expect("disk cache must hit on matching executable identity and host context");
        assert_eq!(hit.platform.architecture, "x64");
        assert_eq!(hit.runtime.modules_abi, "127");
        assert!(
            read_cached_node_runtime(cache_dir.path(), "id-x64-v2", "aarch64:true:x86_64:-")
                .is_none(),
            "different executable identity must miss cache"
        );
        assert!(
            read_cached_node_runtime(cache_dir.path(), "id-x64-v1", "aarch64:false:aarch64:-")
                .is_none(),
            "different Rosetta/native host context must miss cache for universal binaries"
        );
    }

    #[cfg(unix)]
    #[test]
    fn build_cache_platform_uses_probed_node_arch_instead_of_host_tuple() {
        use std::os::unix::fs::PermissionsExt;

        let bin_dir = tempfile::tempdir().unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        let opposite_arch = if cfg!(target_arch = "aarch64") {
            "x64"
        } else {
            "arm64"
        };
        let node_script = bin_dir.path().join("node");
        let body = format!(
            "#!/bin/sh\nprintf '{{\"version\":\"v22.9.0\",\"modules\":\"127\",\"napi\":\"10\",\"engine\":\"12.4\",\"execPath\":\"{}\",\"platform\":\"darwin\",\"arch\":\"{}\"}}'\n",
            node_script.display(),
            opposite_arch
        );
        std::fs::write(&node_script, body).unwrap();
        std::fs::set_permissions(&node_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env: super::super::sandbox_env::ChildEnvironment = HashMap::new();
        env.insert("PATH".into(), bin_dir.path().as_os_str().to_os_string());
        let probed = detect_node_runtime(&env, project_dir.path(), None)
            .expect("synthetic node probe should succeed");
        assert_eq!(probed.platform.os, "darwin");
        assert_eq!(probed.platform.architecture, opposite_arch);
        assert_eq!(probed.runtime.version, "22.9.0");
    }

    #[test]
    fn changing_selected_node_headers_invalidates_the_native_build_cache() {
        let temp = tempfile::tempdir().unwrap();
        let headers_root = temp.path().join(".cache/node-gyp");
        let version_dir = headers_root.join("24.24.0");
        std::fs::create_dir_all(version_dir.join("include/node")).unwrap();
        std::fs::write(version_dir.join("installVersion"), "11\n").unwrap();
        std::fs::write(
            version_dir.join("include/node/node_version.h"),
            "#define NODE_MODULE_VERSION 137\n",
        )
        .unwrap();

        let hash_for = |roots: &[PathBuf]| {
            let mut hasher = Sha256::new();
            hash_selected_node_gyp_headers(roots, &mut hasher).unwrap();
            hex::encode(hasher.finalize())
        };

        let roots = vec![headers_root, temp.path().join(".node-gyp")];
        let before = hash_for(&roots);
        assert_eq!(before, hash_for(&roots));

        std::fs::write(
            version_dir.join("include/node/node_version.h"),
            "#define NODE_MODULE_VERSION 138\n",
        )
        .unwrap();
        let after = hash_for(&roots);
        assert_ne!(
            before, after,
            "modifying cached node-gyp headers must invalidate the native build cache fingerprint"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_toolchain_probe_does_not_hang_when_detached_descendant_inherits_pipes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("detached.pid");
        let probe_script = dir.path().join("slow-probe");
        // Use `setsid` when available (headless Linux dash disables `set -m`),
        // falling back to monitor mode on macOS, and `exec sleep 30` so the
        // foreground wait stays in the probe's own process group.
        let body = format!(
            "#!/bin/sh\nif command -v setsid >/dev/null 2>&1; then\n  setsid sleep 30 <&- &\nelse\n  set -m 2>/dev/null || true\n  sleep 30 <&- &\nfi\necho $! > {:?}\nprintf 'ready\\n'\nexec sleep 30\n",
            pid_file.display().to_string()
        );
        std::fs::write(&probe_script, body).unwrap();
        std::fs::set_permissions(&probe_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env: super::super::sandbox_env::ChildEnvironment = HashMap::new();
        env.insert("PATH".into(), "/usr/bin:/bin".into());

        let started = Instant::now();
        let result = run_bounded_toolchain_probe_with_timeout(
            &probe_script,
            &[],
            &env,
            Duration::from_millis(300),
        );
        let elapsed = started.elapsed();

        if let Ok(pid_text) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = pid_text.trim().parse::<i32>()
        {
            let _ = Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
                .status();
        }

        assert!(
            result.is_none(),
            "timed-out probe must return None rather than partial output"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "timed-out probe must not block waiting on inherited pipe readers (took {elapsed:?})"
        );
    }

    #[cfg(unix)]
    #[test]
    fn native_outputs_match_disk_rejects_intermediate_symlink_directories() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join("pkg");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(pkg_dir.join("build/Release")).unwrap();
        std::fs::create_dir_all(outside_dir.join("Release")).unwrap();
        let real_addon = pkg_dir.join("build/Release/mod.node");
        std::fs::write(&real_addon, b"addon-bytes").unwrap();
        let outside_addon = outside_dir.join("Release/mod.node");
        std::fs::write(&outside_addon, b"addon-bytes").unwrap();

        assert!(has_any_native_output(&pkg_dir));
        let stamps = collect_native_outputs(&pkg_dir);
        assert_eq!(stamps.len(), 1);
        assert!(native_outputs_match_disk(&pkg_dir, &stamps));

        // Replace intermediate directory `build` with a symlink to `outside`.
        std::fs::remove_dir_all(pkg_dir.join("build")).unwrap();
        std::os::unix::fs::symlink(&outside_dir, pkg_dir.join("build")).unwrap();
        assert!(
            !native_outputs_match_disk(&pkg_dir, &stamps),
            "intermediate symlink directory must be rejected"
        );
        assert!(
            !has_any_native_output(&pkg_dir),
            "symlinked build directory must not be traversed as a native output"
        );
    }
}
