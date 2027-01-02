use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

use crate::error::WorkspaceError;
use crate::trust::TrustedDependencies;
use lpm_common::{
    BoundedReadError, CONFIG_FILE_SIZE_CAP_BYTES, read_file_capped, strip_utf8_bom_bytes,
    strip_utf8_bom_str,
};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PackageJson {
    pub name: Option<String>,

    pub version: Option<String>,

    pub dependencies: HashMap<String, String>,

    pub dev_dependencies: HashMap<String, String>,

    pub peer_dependencies: HashMap<String, String>,

    /// `peerDependenciesMeta` — per-peer typed metadata.
    ///
    /// Today only the `optional` flag is read. npm's contract: when
    /// `optional: true`, an unresolved peer is a silent skip; when
    /// `optional: false` (or absent), an unresolved peer is a
    /// resolution error. LPM's existing `check_unmet_peers` enforces
    /// this at the resolver, and the v2 linker's peer-edge synthesis
    /// (`augment_with_peer_edges`) needs the same distinction so it
    /// can emit a clearer trace for the truly-optional case versus
    /// the "resolver should have caught this" case.
    ///
    /// Lossy parse: any nested shape we don't model is silently
    /// dropped. The Default flag for an entry is `false`, which
    /// matches the implicit npm contract (peer is required unless
    /// declared otherwise).
    pub peer_dependencies_meta: HashMap<String, PeerDependencyMeta>,

    pub optional_dependencies: HashMap<String, String>,

    /// `dependenciesMeta` — per-dependency install settings, keyed by the
    /// name the project declares the dependency under. Only `injected` is
    /// read (see [`WorkspaceInjection`]). Lossy parse, as for
    /// `peerDependenciesMeta`: an entry of a shape LPM doesn't model is
    /// dropped.
    pub dependencies_meta: HashMap<String, DependencyMeta>,

    /// npm overrides / yarn resolutions — force specific versions for
    /// direct and transitive dependencies.
    ///
    /// **Lossy deserialization.** The npm spec allows override values to
    /// be EITHER a string (`"axios": "^1.15.2"` — simple version pin) OR
    /// a nested object (`"path-scurry": {"lru-cache": "^11.3.5"}` —
    /// "only override `lru-cache` to ^11.3.5 when `path-scurry` is in
    /// scope"). LPM's resolver does not currently apply nested overrides,
    /// but a strict `HashMap<String, String>` deserializer would fail to
    /// parse the entire `package.json` of any dep that ships nested
    /// overrides — including [rollup](https://github.com/rollup/rollup)
    /// which has them in its lockfile-fence overrides block. That broke
    /// `lpm-linker::create_bin_links` (no rollup CLI in
    /// `node_modules/.bin/`) plus any other read-`package.json`
    /// consumer (security analysis, lifecycle scripts, etc.).
    ///
    /// The manifest normalizer keeps the simple `String`-valued
    /// entries and records unsupported shapes for install and doctor
    /// compatibility warnings.
    pub overrides: HashMap<String, String>,

    /// Yarn-style resolutions (same purpose as overrides). Same
    /// lossy-string-map handling as `overrides`: yarn also supports
    /// nested resolution objects, which we drop during normalization.
    pub resolutions: HashMap<String, String>,

    /// String-valued `package.json > pnpm.overrides` entries extracted during parsing.
    pub pnpm_overrides: HashMap<String, String>,

    /// Top-level `overrides` keys merged in from `pnpm-workspace.yaml` so
    /// parse errors attribute them to `pnpm-workspace.yaml` rather than `package.json`.
    pub workspace_yaml_override_keys: std::collections::HashSet<String>,

    /// Top-level `patchedDependencies` keys merged in from `pnpm-workspace.yaml` so
    /// drift checks and install guards attribute them accurately.
    pub workspace_yaml_patched_dependency_keys: std::collections::HashSet<String>,

    /// Top-level `overrides` and `resolutions` entries whose values are
    /// not strings. The supported entries remain usable; compatibility
    /// checks surface these ignored entries without rejecting the manifest.
    pub unsupported_override_values: Vec<String>,

    /// Non-object dependency sections or non-string dependency version values
    /// observed during parsing. Third-party `node_modules` manifests stay
    /// lenient; project and workspace installs call [`Self::validate_dependency_specs`].
    pub invalid_dependency_specs: Vec<String>,

    pub workspaces: Option<WorkspacesConfig>,

    /// Publish-time package projection. Workspace consumers link to
    /// `directory` when it is declared, matching pnpm's local-package view.
    pub publish_config: PublishConfig,

    /// LPM-specific config section (decided: config goes in package.json "lpm" key).
    pub lpm: Option<LpmConfig>,

    /// Engine version constraints (e.g., `{"node": ">=22.0.0"}`).
    pub engines: HashMap<String, String>,

    /// Declared package manager specification (e.g., `"lpm@0.90.0"`).
    pub package_manager: Option<String>,

    /// Structured development engine constraints (`devEngines.runtime`, `devEngines.packageManager`).
    pub dev_engines: Option<Box<DevEngines>>,

    /// Operating-system allow/deny selectors from package.json.
    pub os: Vec<String>,

    /// CPU-architecture allow/deny selectors from package.json.
    pub cpu: Vec<String>,

    /// libc allow/deny selectors from package.json.
    pub libc: Vec<String>,

    /// Scripts defined in package.json (e.g., "build": "tsup", "dev": "vite dev").
    pub scripts: HashMap<String, String>,

    /// Whether package.json declares a top-level `"jest"` configuration entry.
    pub has_jest_config: bool,

    /// Arbitrary key-value config declared in package.json `"config"` (exported as `npm_package_config_*`).
    pub config: HashMap<String, serde_json::Value>,

    /// `gypfile`: `false` says the `binding.gyp` beside the manifest isn't
    /// to be built by an install that names no `install` script.
    pub gypfile: Option<bool>,

    /// Binary executables exposed by this package.
    pub bin: Option<BinConfig>,

    /// `directories.bin` directory used when `bin` is absent.
    pub directories_bin: Option<String>,

    /// Centralized version catalogs for monorepos.
    /// Root defines versions, members use `"catalog:"` or `"catalog:{name}"`.
    ///
    /// Example:
    /// ```json
    /// {
    ///   "catalogs": {
    ///     "default": { "react": "^18.2.0", "react-dom": "^18.2.0" },
    ///     "testing": { "jest": "^29.0.0", "vitest": "^1.0.0" }
    ///   }
    /// }
    /// ```
    pub catalogs: HashMap<String, HashMap<String, String>>,

    /// Top-level `patchedDependencies` (Bun / npm 12 format), captured raw so
    /// migration can translate it into `lpm.patchedDependencies`.
    pub patched_dependencies: serde_json::Value,

    /// Top-level `packageExtensions` (npm 12 / Bun 1.5 format), honored as the
    /// lowest-precedence source during install and translated by `lpm migrate`.
    pub package_extensions: Option<serde_json::Value>,

    /// Raw `peerDependencyRules` loaded from `pnpm-workspace.yaml`.
    pub workspace_yaml_peer_dependency_rules: Option<serde_json::Value>,

    /// Raw `auditConfig` loaded from `pnpm-workspace.yaml`.
    pub workspace_yaml_audit_config: Option<serde_json::Value>,

    /// Captures the `pnpm` namespace from `package.json` as raw JSON.
    ///
    /// Stays untyped so unsupported shapes (e.g. an object-valued
    /// `pnpm.overrides` entry, an unknown subfield) don't break
    /// unrelated commands that just read `package.json`. Compatibility
    /// gaps are surfaced through [`PackageJson::manifest_compat_issues`]
    /// — install-time warnings, `lpm doctor` checks, and structured
    /// migrate-time errors when the planner encounters a value LPM
    /// can't translate.
    pub pnpm: Option<PnpmRaw>,
}

impl PackageJson {
    /// Returns this package's version when present and valid semver, or
    /// `"0.0.0"` when missing or non-semver. Used when comparing workspace
    /// member versions for local linking; publishing still validates raw
    /// `self.version`.
    pub fn workspace_version(&self) -> &str {
        self.version
            .as_deref()
            .map(str::trim)
            .filter(|version| !version.is_empty() && lpm_semver::Version::parse(version).is_ok())
            .unwrap_or("0.0.0")
    }

    /// The specifier an install uses for the dependency the project declares
    /// as `name`: from `optionalDependencies`, else `dependencies`, else
    /// `devDependencies`, else `peerDependencies`.
    pub fn declared_dependency_spec(&self, name: &str) -> Option<&str> {
        self.optional_dependencies
            .get(name)
            .or_else(|| self.dependencies.get(name))
            .or_else(|| self.dev_dependencies.get(name))
            .or_else(|| self.peer_dependencies.get(name))
            .map(String::as_str)
    }

    /// Whether this workspace root manifest sets `injectWorkspacePackages`
    /// (see [`WorkspaceInjection`]).
    #[inline]
    pub fn inject_workspace_packages(&self) -> bool {
        self.lpm
            .as_ref()
            .and_then(|lpm| lpm.inject_workspace_packages)
            .unwrap_or(false)
    }

    /// The scripts this workspace root manifest names in
    /// `syncInjectedDepsAfterScripts`.
    pub fn sync_injected_deps_after_scripts(&self) -> &[String] {
        self.lpm
            .as_ref()
            .and_then(|lpm| lpm.sync_injected_deps_after_scripts.as_deref())
            .unwrap_or_default()
    }

    /// Reject non-object dependency sections and non-string dependency version
    /// specifiers recorded during deserialization. Callers parsing project or
    /// workspace manifests call this so invalid dependency shapes fail clearly
    /// instead of being silently skipped.
    pub fn validate_dependency_specs(&self) -> Result<(), String> {
        self.validate_dependency_specs_at(None)
    }

    pub fn validate_dependency_specs_at(&self, manifest_path: Option<&Path>) -> Result<(), String> {
        if self.invalid_dependency_specs.is_empty() {
            return Ok(());
        }
        let target = manifest_path.map_or_else(
            || "package.json".to_string(),
            |path| path.display().to_string(),
        );
        Err(format!(
            "invalid dependency specification in {target}: {}",
            self.invalid_dependency_specs.join("; ")
        ))
    }
}

/// Validates a JSON string (UTF-8 and surrogate pairs) without allocating.
struct ValidatedIgnoredStr;
impl<'de> Deserialize<'de> for ValidatedIgnoredStr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ValidatedIgnoredStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON string")
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredStr)
            }
        }
        d.deserialize_str(V)
    }
}

/// Validates JSON values (UTF-8 strings/surrogates, finite numbers,
/// recursion depth) without allocating a `serde_json::Value` tree.
struct ValidatedIgnoredJson;
impl<'de> Deserialize<'de> for ValidatedIgnoredJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ValidatedIgnoredJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any valid JSON value")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ValidatedIgnoredJson)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                Ok(ValidatedIgnoredJson)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<ValidatedIgnoredStr, ValidatedIgnoredJson>()?
                    .is_some()
                {}
                Ok(ValidatedIgnoredJson)
            }
        }
        d.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for PackageJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LossyString(Option<String>);
        impl<'de> Deserialize<'de> for LossyString {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyString;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(LossyString(Some(v.to_owned())))
                    }
                    fn visit_string<E: serde::de::Error>(
                        self,
                        v: String,
                    ) -> Result<Self::Value, E> {
                        Ok(LossyString(Some(v)))
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyString(None))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                        Ok(LossyString(None))
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        while map
                            .next_entry::<ValidatedIgnoredStr, ValidatedIgnoredJson>()?
                            .is_some()
                        {}
                        Ok(LossyString(None))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct LossyBool(Option<bool>);
        impl<'de> Deserialize<'de> for LossyBool {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyBool;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                        Ok(LossyBool(Some(v)))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyBool(None))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                        Ok(LossyBool(None))
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        while map
                            .next_entry::<ValidatedIgnoredStr, ValidatedIgnoredJson>()?
                            .is_some()
                        {}
                        Ok(LossyBool(None))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct DependencySectionSeed<'a> {
            section: &'a str,
            invalid: &'a mut Vec<String>,
        }
        impl<'de> serde::de::DeserializeSeed<'de> for DependencySectionSeed<'_> {
            type Value = HashMap<String, String>;
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<Self::Value, D::Error> {
                struct V<'a> {
                    section: &'a str,
                    invalid: &'a mut Vec<String>,
                }
                impl<'de> serde::de::Visitor<'de> for V<'_> {
                    type Value = HashMap<String, String>;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a dependency map")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut out = HashMap::with_capacity(map.size_hint().unwrap_or(0));
                        let mut bad_keys = std::collections::BTreeSet::new();
                        while let Some((k, v)) = map.next_entry::<KeyStr<'de>, LossyString>()? {
                            if let Some(s) = v.0 {
                                bad_keys.remove(k.0.as_ref());
                                out.insert(k.0.into_owned(), s);
                            } else {
                                out.remove(k.0.as_ref());
                                bad_keys.insert(k.0.into_owned());
                            }
                        }
                        for key in bad_keys {
                            self.invalid.push(format!(
                                "`{}.{key}` must be a string version specifier",
                                self.section
                            ));
                        }
                        Ok(out)
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        self.invalid
                            .push(format!("`{}` must be a JSON object", self.section));
                        Ok(HashMap::new())
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        self.invalid
                            .push(format!("`{}` must be a JSON object", self.section));
                        Ok(HashMap::new())
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        self.invalid
                            .push(format!("`{}` must be a JSON object", self.section));
                        Ok(HashMap::new())
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        self.invalid
                            .push(format!("`{}` must be a JSON object", self.section));
                        Ok(HashMap::new())
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        self.invalid
                            .push(format!("`{}` must be a JSON object", self.section));
                        Ok(HashMap::new())
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(HashMap::new())
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(HashMap::new())
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut non_empty = false;
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {
                            non_empty = true;
                        }
                        if non_empty {
                            self.invalid
                                .push(format!("`{}` must be a JSON object", self.section));
                        }
                        Ok(HashMap::new())
                    }
                }
                d.deserialize_any(V {
                    section: self.section,
                    invalid: self.invalid,
                })
            }
        }

        struct LossyStringMap(HashMap<String, String>);
        impl<'de> Deserialize<'de> for LossyStringMap {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyStringMap;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut out = HashMap::with_capacity(map.size_hint().unwrap_or(0));
                        while let Some((k, v)) = map.next_entry::<KeyStr<'de>, LossyString>()? {
                            if let Some(s) = v.0 {
                                out.insert(k.0.into_owned(), s);
                            } else {
                                out.remove(k.0.as_ref());
                            }
                        }
                        Ok(LossyStringMap(out))
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyStringMap(HashMap::new()))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                        Ok(LossyStringMap(HashMap::new()))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct LossyStringVec(Vec<String>);
        impl<'de> Deserialize<'de> for LossyStringVec {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyStringVec;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                        while let Some(v) = seq.next_element::<LossyString>()? {
                            if let Some(s) = v.0 {
                                out.push(s);
                            }
                        }
                        Ok(LossyStringVec(out))
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyStringVec(Vec::new()))
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        while map
                            .next_entry::<ValidatedIgnoredStr, ValidatedIgnoredJson>()?
                            .is_some()
                        {}
                        Ok(LossyStringVec(Vec::new()))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct LossyBinConfig(Option<BinConfig>);
        impl<'de> Deserialize<'de> for LossyBinConfig {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyBinConfig;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(Some(BinConfig::Single(v.to_owned()))))
                    }
                    fn visit_string<E: serde::de::Error>(
                        self,
                        v: String,
                    ) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(Some(BinConfig::Single(v))))
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut out = HashMap::with_capacity(map.size_hint().unwrap_or(0));
                        while let Some((k, v)) = map.next_entry::<KeyStr<'de>, LossyString>()? {
                            if let Some(s) = v.0 {
                                out.insert(k.0.into_owned(), s);
                            } else {
                                out.remove(k.0.as_ref());
                            }
                        }
                        Ok(LossyBinConfig(Some(BinConfig::Map(out))))
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyBinConfig(None))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                        Ok(LossyBinConfig(None))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct LossyPublishConfig(PublishConfig);
        impl<'de> Deserialize<'de> for LossyPublishConfig {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = LossyPublishConfig;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut directory = None;
                        let mut link_directory = None;
                        while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                            if key.0 == "directory" {
                                directory = map.next_value::<LossyString>()?.0;
                            } else if key.0 == "linkDirectory" {
                                link_directory = map.next_value::<LossyBool>()?.0;
                            } else {
                                let _ = map.next_value::<ValidatedIgnoredJson>()?;
                            }
                        }
                        Ok(LossyPublishConfig(PublishConfig {
                            directory,
                            link_directory,
                        }))
                    }
                    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<ValidatedIgnoredJson>()?.is_some() {}
                        Ok(LossyPublishConfig(PublishConfig::default()))
                    }
                }
                d.deserialize_any(V)
            }
        }

        struct PackageJsonVisitor;
        impl<'de> serde::de::Visitor<'de> for PackageJsonVisitor {
            type Value = PackageJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut pkg = PackageJson::default();
                let mut overrides_val: Option<serde_json::Value> = None;
                let mut resolutions_val: Option<serde_json::Value> = None;
                let mut workspaces_val: Option<serde_json::Value> = None;
                let mut lpm_val: Option<serde_json::Value> = None;
                let mut pnpm_val: Option<serde_json::Value> = None;
                let mut catalog_val: Option<serde_json::Value> = None;
                let mut catalogs_val: Option<serde_json::Value> = None;

                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    match key.0.as_ref() {
                        "name" => pkg.name = map.next_value::<LossyString>()?.0,
                        "version" => pkg.version = map.next_value::<LossyString>()?.0,
                        "dependencies" => {
                            pkg.invalid_dependency_specs
                                .retain(|e| !e.starts_with("`dependencies"));
                            pkg.dependencies = map.next_value_seed(DependencySectionSeed {
                                section: "dependencies",
                                invalid: &mut pkg.invalid_dependency_specs,
                            })?;
                        }
                        "devDependencies" => {
                            pkg.invalid_dependency_specs
                                .retain(|e| !e.starts_with("`devDependencies"));
                            pkg.dev_dependencies = map.next_value_seed(DependencySectionSeed {
                                section: "devDependencies",
                                invalid: &mut pkg.invalid_dependency_specs,
                            })?;
                        }
                        "peerDependencies" => {
                            pkg.invalid_dependency_specs
                                .retain(|e| !e.starts_with("`peerDependencies"));
                            pkg.peer_dependencies = map.next_value_seed(DependencySectionSeed {
                                section: "peerDependencies",
                                invalid: &mut pkg.invalid_dependency_specs,
                            })?;
                        }
                        "peerDependenciesMeta" => {
                            let val = map.next_value::<serde_json::Value>()?;
                            pkg.peer_dependencies_meta = peer_meta_map_from_value(Some(&val));
                        }
                        "optionalDependencies" => {
                            pkg.invalid_dependency_specs
                                .retain(|e| !e.starts_with("`optionalDependencies"));
                            pkg.optional_dependencies =
                                map.next_value_seed(DependencySectionSeed {
                                    section: "optionalDependencies",
                                    invalid: &mut pkg.invalid_dependency_specs,
                                })?;
                        }
                        "dependenciesMeta" => {
                            let val = map.next_value::<serde_json::Value>()?;
                            pkg.dependencies_meta = dependency_meta_map_from_value(Some(&val));
                        }
                        "overrides" => {
                            overrides_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "resolutions" => {
                            resolutions_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "workspaces" => {
                            workspaces_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "publishConfig" => {
                            pkg.publish_config = map.next_value::<LossyPublishConfig>()?.0;
                        }
                        "lpm" => {
                            lpm_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "engines" => pkg.engines = map.next_value::<LossyStringMap>()?.0,
                        "packageManager" => {
                            pkg.package_manager = map.next_value::<LossyString>()?.0;
                        }
                        "devEngines" => {
                            let val = map.next_value::<serde_json::Value>()?;
                            pkg.dev_engines = dev_engines_from_value(Some(&val));
                        }
                        "os" => pkg.os = map.next_value::<LossyStringVec>()?.0,
                        "cpu" => pkg.cpu = map.next_value::<LossyStringVec>()?.0,
                        "libc" => pkg.libc = map.next_value::<LossyStringVec>()?.0,
                        "scripts" => pkg.scripts = map.next_value::<LossyStringMap>()?.0,
                        "jest" => {
                            struct HasJestConfig(bool);
                            impl<'de> Deserialize<'de> for HasJestConfig {
                                fn deserialize<D: serde::Deserializer<'de>>(
                                    d: D,
                                ) -> Result<Self, D::Error> {
                                    struct V;
                                    impl<'de> serde::de::Visitor<'de> for V {
                                        type Value = HasJestConfig;
                                        fn expecting(
                                            &self,
                                            f: &mut std::fmt::Formatter<'_>,
                                        ) -> std::fmt::Result
                                        {
                                            f.write_str("any JSON value")
                                        }
                                        fn visit_bool<E: serde::de::Error>(
                                            self,
                                            _: bool,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_i64<E: serde::de::Error>(
                                            self,
                                            _: i64,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_u64<E: serde::de::Error>(
                                            self,
                                            _: u64,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_f64<E: serde::de::Error>(
                                            self,
                                            _: f64,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_str<E: serde::de::Error>(
                                            self,
                                            v: &str,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(!v.trim().is_empty()))
                                        }
                                        fn visit_unit<E: serde::de::Error>(
                                            self,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_none<E: serde::de::Error>(
                                            self,
                                        ) -> Result<Self::Value, E>
                                        {
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_seq<A: serde::de::SeqAccess<'de>>(
                                            self,
                                            mut seq: A,
                                        ) -> Result<Self::Value, A::Error>
                                        {
                                            while seq
                                                .next_element::<ValidatedIgnoredJson>()?
                                                .is_some()
                                            {
                                            }
                                            Ok(HasJestConfig(false))
                                        }
                                        fn visit_map<A: serde::de::MapAccess<'de>>(
                                            self,
                                            mut map: A,
                                        ) -> Result<Self::Value, A::Error>
                                        {
                                            while map
                                                .next_entry::<ValidatedIgnoredStr, ValidatedIgnoredJson>()?
                                                .is_some()
                                            {}
                                            Ok(HasJestConfig(true))
                                        }
                                    }
                                    d.deserialize_any(V)
                                }
                            }
                            pkg.has_jest_config = map.next_value::<HasJestConfig>()?.0;
                        }
                        "config" => {
                            let val = map.next_value::<serde_json::Value>()?;
                            if let Some(obj) = val.as_object() {
                                pkg.config =
                                    obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                            }
                        }
                        "gypfile" => pkg.gypfile = map.next_value::<LossyBool>()?.0,
                        "bin" => pkg.bin = map.next_value::<LossyBinConfig>()?.0,
                        "directories" => {
                            pkg.directories_bin =
                                map.next_value::<LossyOptionalDirectoriesBin>()?.0;
                        }
                        "catalog" => {
                            catalog_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "catalogs" => {
                            catalogs_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "pnpm" => {
                            pnpm_val = Some(map.next_value::<serde_json::Value>()?);
                        }
                        "patchedDependencies" => {
                            pkg.patched_dependencies = map.next_value::<serde_json::Value>()?;
                        }
                        "packageExtensions" => {
                            let val = map.next_value::<serde_json::Value>()?;
                            pkg.package_extensions = (!val.is_null()).then_some(val);
                        }
                        _ => {
                            let _ = map.next_value::<ValidatedIgnoredJson>()?;
                        }
                    }
                }

                let (overrides, mut unsupported_override_values) =
                    override_map_from_value("overrides", overrides_val.as_ref());
                let (resolutions, unsupported_resolutions) =
                    override_map_from_value("resolutions", resolutions_val.as_ref());
                unsupported_override_values.extend(unsupported_resolutions);
                let pnpm_overrides = if let Some(pnpm_overrides_val) = pnpm_val
                    .as_ref()
                    .and_then(serde_json::Value::as_object)
                    .and_then(|pnpm| pnpm.get("overrides"))
                    .filter(|val| !val.is_null())
                {
                    let (parsed_pnpm, unsupported_pnpm) =
                        override_map_from_value("pnpm.overrides", Some(pnpm_overrides_val));
                    unsupported_override_values.extend(unsupported_pnpm);
                    parsed_pnpm
                } else {
                    HashMap::new()
                };
                pkg.overrides = overrides;
                pkg.resolutions = resolutions;
                pkg.pnpm_overrides = pnpm_overrides;
                pkg.unsupported_override_values = unsupported_override_values;

                if let Some(ws) = workspaces_val
                    .as_ref()
                    .and_then(serde_json::Value::as_object)
                {
                    merge_default_catalog(&mut pkg.catalogs, ws.get("catalog"));
                    merge_named_catalogs(&mut pkg.catalogs, ws.get("catalogs"));
                }
                merge_default_catalog(&mut pkg.catalogs, catalog_val.as_ref());
                merge_named_catalogs(&mut pkg.catalogs, catalogs_val.as_ref());

                if let Some(ws_val) = workspaces_val {
                    pkg.workspaces = Some(serde_json::from_value(ws_val).map_err(|e| {
                        serde::de::Error::custom(format!(
                            "failed to parse package.json field `workspaces`: {e}"
                        ))
                    })?);
                }
                if let Some(lpm_v) = lpm_val {
                    pkg.lpm = Some(serde_json::from_value(lpm_v).map_err(|e| {
                        serde::de::Error::custom(format!(
                            "failed to parse package.json field `lpm`: {e}"
                        ))
                    })?);
                }
                if let Some(pnpm_v) = pnpm_val {
                    pkg.pnpm = Some(serde_json::from_value(pnpm_v).map_err(|e| {
                        serde::de::Error::custom(format!(
                            "failed to parse package.json field `pnpm`: {e}"
                        ))
                    })?);
                }

                Ok(pkg)
            }
        }

        deserializer.deserialize_map(PackageJsonVisitor)
    }
}

pub fn package_json_from_value(value: &serde_json::Value) -> Result<PackageJson, String> {
    if !value.is_object() {
        return Err("expected package.json object".to_string());
    }
    PackageJson::deserialize(value).map_err(|error| error.to_string())
}

impl PackageJson {
    /// Borrow string-valued `package.json > pnpm.overrides` entries, if present.
    pub fn pnpm_overrides_map(&self) -> &HashMap<String, String> {
        &self.pnpm_overrides
    }

    /// Return `package.json > pnpm.packageExtensions` when present and non-null.
    pub fn pnpm_package_extensions_value(&self) -> Option<&serde_json::Value> {
        self.pnpm
            .as_ref()
            .map(|pnpm| &pnpm.package_extensions)
            .filter(|val| !val.is_null())
    }

    /// Return top-level `package.json > patchedDependencies` when present and non-null.
    pub fn top_level_patched_dependencies_value(&self) -> Option<&serde_json::Value> {
        (!self.patched_dependencies.is_null()).then_some(&self.patched_dependencies)
    }

    /// Return top-level `package.json > packageExtensions` when present and non-null.
    pub fn top_level_package_extensions_value(&self) -> Option<&serde_json::Value> {
        self.package_extensions
            .as_ref()
            .filter(|val| !val.is_null())
    }

    /// Combined `peerDependencyRules` from `pnpm-workspace.yaml` (lower precedence)
    /// and `package.json > pnpm.peerDependencyRules` (higher precedence).
    pub fn effective_pnpm_peer_dependency_rules_value(&self) -> Option<serde_json::Value> {
        let yaml = self
            .workspace_yaml_peer_dependency_rules
            .as_ref()
            .filter(|v| !v.is_null());
        let json = self
            .pnpm
            .as_ref()
            .map(|p| &p.peer_dependency_rules)
            .filter(|v| !v.is_null());
        match (yaml, json) {
            (None, None) => None,
            (Some(y), None) => Some(y.clone()),
            (None, Some(j)) => Some(j.clone()),
            (Some(y), Some(j)) => Some(merge_pnpm_peer_rules_json(y, j)),
        }
    }

    /// Combined `auditConfig` from `pnpm-workspace.yaml` and `package.json > pnpm.auditConfig`.
    pub fn effective_pnpm_audit_config_value(&self) -> Option<serde_json::Value> {
        let yaml = self
            .workspace_yaml_audit_config
            .as_ref()
            .filter(|v| !v.is_null());
        let json = self
            .pnpm
            .as_ref()
            .map(|p| &p.audit_config)
            .filter(|v| !v.is_null());
        match (yaml, json) {
            (None, None) => None,
            (Some(y), None) => Some(y.clone()),
            (None, Some(j)) => Some(j.clone()),
            (Some(y), Some(j)) => Some(merge_pnpm_audit_config_json(y, j)),
        }
    }
}

fn merge_pnpm_peer_rules_json(
    yaml: &serde_json::Value,
    json: &serde_json::Value,
) -> serde_json::Value {
    let (Some(yaml_obj), Some(json_obj)) = (yaml.as_object(), json.as_object()) else {
        return json.clone();
    };
    let mut merged = yaml_obj.clone();
    for list_key in ["ignoreMissing", "allowAny"] {
        if let Some(json_val) = json_obj.get(list_key) {
            match (merged.get_mut(list_key), json_val.as_array()) {
                (Some(serde_json::Value::Array(dst)), Some(src)) => {
                    for item in src {
                        if !dst.contains(item) {
                            dst.push(item.clone());
                        }
                    }
                }
                _ => {
                    merged.insert(list_key.to_string(), json_val.clone());
                }
            }
        }
    }
    if let Some(json_allowed) = json_obj.get("allowedVersions") {
        match (merged.get_mut("allowedVersions"), json_allowed.as_object()) {
            (Some(serde_json::Value::Object(dst)), Some(src)) => {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            _ => {
                merged.insert("allowedVersions".to_string(), json_allowed.clone());
            }
        }
    }
    serde_json::Value::Object(merged)
}

fn merge_pnpm_audit_config_json(
    yaml: &serde_json::Value,
    json: &serde_json::Value,
) -> serde_json::Value {
    let (Some(yaml_obj), Some(json_obj)) = (yaml.as_object(), json.as_object()) else {
        return json.clone();
    };
    let mut merged = yaml_obj.clone();
    for list_key in ["ignoreGhsas", "ignoreCves"] {
        if let Some(json_val) = json_obj.get(list_key) {
            match (merged.get_mut(list_key), json_val.as_array()) {
                (Some(serde_json::Value::Array(dst)), Some(src)) => {
                    for item in src {
                        if !dst.contains(item) {
                            dst.push(item.clone());
                        }
                    }
                }
                _ => {
                    merged.insert(list_key.to_string(), json_val.clone());
                }
            }
        }
    }
    serde_json::Value::Object(merged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DevEngineOnFail {
    Ignore,
    Warn,
    #[default]
    Error,
    Download,
}

impl DevEngineOnFail {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevEngineEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, rename = "onFail")]
    pub on_fail: DevEngineOnFail,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevEngines {
    #[serde(default)]
    pub runtime: Vec<DevEngineEntry>,
    #[serde(default, rename = "packageManager")]
    pub package_manager: Vec<DevEngineEntry>,
    #[serde(skip)]
    pub invalid_fields: Vec<String>,
}

fn parse_dev_engine_list(
    field_name: &str,
    value: Option<&serde_json::Value>,
    invalid: &mut Vec<String>,
) -> Vec<DevEngineEntry> {
    let Some(value) = value else {
        return Vec::new();
    };
    let items: &[serde_json::Value] = match value {
        serde_json::Value::Object(_) => std::slice::from_ref(value),
        serde_json::Value::Array(arr) => arr.as_slice(),
        serde_json::Value::Null => return Vec::new(),
        _ => {
            invalid.push(format!(
                "devEngines.{field_name} must be an object or array of objects"
            ));
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            invalid.push(format!("devEngines.{field_name}[{idx}] must be an object"));
            continue;
        };
        let Some(name) = obj
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            invalid.push(format!(
                "devEngines.{field_name}[{idx}].name must be a non-empty string"
            ));
            continue;
        };
        let version = match obj.get("version") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
                Some(s.trim().to_string())
            }
            Some(_) => {
                invalid.push(format!(
                    "devEngines.{field_name}[{idx}].version must be a non-empty string"
                ));
                continue;
            }
        };
        let on_fail = match obj.get("onFail") {
            None | Some(serde_json::Value::Null) => DevEngineOnFail::Error,
            Some(serde_json::Value::String(s)) => match DevEngineOnFail::parse(s.trim()) {
                Some(parsed) => parsed,
                None => {
                    invalid.push(format!(
                        "devEngines.{field_name}[{idx}].onFail has unsupported value {s:?} (expected ignore, warn, error, or download)"
                    ));
                    continue;
                }
            },
            Some(_) => {
                invalid.push(format!(
                    "devEngines.{field_name}[{idx}].onFail must be a string"
                ));
                continue;
            }
        };
        out.push(DevEngineEntry {
            name: name.to_string(),
            version,
            on_fail,
        });
    }
    out
}

pub fn parse_dev_engines_package_manager(
    value: Option<&serde_json::Value>,
) -> (Vec<DevEngineEntry>, Vec<String>) {
    let Some(value) = value else {
        return (Vec::new(), Vec::new());
    };
    if value.is_null() {
        return (Vec::new(), Vec::new());
    }
    let mut invalid_fields = Vec::new();
    let Some(obj) = value.as_object() else {
        invalid_fields.push("devEngines must be an object".to_string());
        return (Vec::new(), invalid_fields);
    };
    let entries = parse_dev_engine_list(
        "packageManager",
        obj.get("packageManager"),
        &mut invalid_fields,
    );
    (entries, invalid_fields)
}

fn dev_engines_from_value(value: Option<&serde_json::Value>) -> Option<Box<DevEngines>> {
    let value = value?;
    if value.is_null() {
        return None;
    }
    let mut invalid_fields = Vec::new();
    let Some(obj) = value.as_object() else {
        invalid_fields.push("devEngines must be an object".to_string());
        return Some(Box::new(DevEngines {
            invalid_fields,
            ..Default::default()
        }));
    };
    let runtime = parse_dev_engine_list("runtime", obj.get("runtime"), &mut invalid_fields);
    let package_manager = parse_dev_engine_list(
        "packageManager",
        obj.get("packageManager"),
        &mut invalid_fields,
    );
    Some(Box::new(DevEngines {
        runtime,
        package_manager,
        invalid_fields,
    }))
}

fn lossy_string_map_from_value(value: Option<&serde_json::Value>) -> HashMap<String, String> {
    let Some(obj) = value.and_then(serde_json::Value::as_object) else {
        return HashMap::new();
    };

    obj.iter()
        .filter_map(|(key, value)| {
            value
                .as_str()
                .map(|string| (key.clone(), string.to_string()))
        })
        .collect()
}

fn override_map_from_value(
    field: &str,
    value: Option<&serde_json::Value>,
) -> (HashMap<String, String>, Vec<String>) {
    let Some(value) = value else {
        return (HashMap::new(), Vec::new());
    };
    let Some(obj) = value.as_object() else {
        return (
            HashMap::new(),
            vec![format!("`{field}` ({})", json_value_kind(value))],
        );
    };

    let mut supported = HashMap::with_capacity(obj.len());
    let mut unsupported = Vec::new();
    for (key, value) in obj {
        if let Some(target) = value.as_str() {
            supported.insert(key.clone(), target.to_string());
        } else {
            unsupported.push(format!("`{field}.{key}` ({})", json_value_kind(value)));
        }
    }
    (supported, unsupported)
}

fn json_value_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "nested object",
    }
}

fn merge_named_catalogs(
    into: &mut HashMap<String, HashMap<String, String>>,
    value: Option<&serde_json::Value>,
) {
    for (catalog_name, entries) in lossy_nested_string_map_from_value(value) {
        into.entry(catalog_name).or_default().extend(entries);
    }
}

fn merge_default_catalog(
    into: &mut HashMap<String, HashMap<String, String>>,
    value: Option<&serde_json::Value>,
) {
    let Some(obj) = value.and_then(serde_json::Value::as_object) else {
        return;
    };
    let entries: HashMap<String, String> = obj
        .iter()
        .filter_map(|(key, val)| val.as_str().map(|s| (key.clone(), s.to_string())))
        .collect();
    into.entry("default".to_string())
        .or_default()
        .extend(entries);
}

fn lossy_nested_string_map_from_value(
    value: Option<&serde_json::Value>,
) -> HashMap<String, HashMap<String, String>> {
    let Some(obj) = value.and_then(serde_json::Value::as_object) else {
        return HashMap::new();
    };

    obj.iter()
        .filter_map(|(key, value)| {
            let nested = value.as_object()?;
            let map = nested
                .iter()
                .filter_map(|(entry_key, entry_value)| {
                    entry_value
                        .as_str()
                        .map(|entry_value| (entry_key.clone(), entry_value.to_string()))
                })
                .collect();
            Some((key.clone(), map))
        })
        .collect()
}

fn peer_meta_map_from_value(
    value: Option<&serde_json::Value>,
) -> HashMap<String, PeerDependencyMeta> {
    let Some(obj) = value.and_then(serde_json::Value::as_object) else {
        return HashMap::new();
    };

    obj.iter()
        .filter_map(|(key, value)| {
            serde_json::from_value(value.clone())
                .ok()
                .map(|meta| (key.clone(), meta))
        })
        .collect()
}

fn dependency_meta_map_from_value(
    value: Option<&serde_json::Value>,
) -> HashMap<String, DependencyMeta> {
    let Some(obj) = value.and_then(serde_json::Value::as_object) else {
        return HashMap::new();
    };

    obj.iter()
        .filter_map(|(key, value)| {
            serde_json::from_value(value.clone())
                .ok()
                .map(|meta| (key.clone(), meta))
        })
        .collect()
}

fn bin_config_from_value(value: &serde_json::Value) -> Option<BinConfig> {
    if let Some(path) = value.as_str() {
        return Some(BinConfig::Single(path.to_string()));
    }

    value
        .as_object()
        .map(|_| BinConfig::Map(lossy_string_map_from_value(Some(value))))
}

/// The package directory exposed to registry consumers and local workspace links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishConfig {
    /// Path relative to the package root that contains the publishable package tree.
    pub directory: Option<String>,
    /// When `Some(false)`, workspace links point to the member directory itself
    /// rather than `publishConfig.directory`.
    pub link_directory: Option<bool>,
}

/// Per-peer metadata from `peerDependenciesMeta`.
///
/// npm spec: each key in `peerDependenciesMeta` mirrors a key in
/// `peerDependencies` (or, less commonly, declares a peer that's
/// purely optional and not listed in `peerDependencies`). The value
/// is an object with optional flags. Today LPM only reads `optional`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct PeerDependencyMeta {
    /// `true` iff this peer is optional — an unresolved peer is a
    /// silent skip rather than a resolution error.
    #[serde(default)]
    pub optional: bool,
}

/// Per-dependency metadata from `dependenciesMeta`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct DependencyMeta {
    /// `true` installs a workspace dependency as a copy of the member's
    /// files in the store rather than as a link to its folder.
    #[serde(default)]
    pub injected: bool,
}

/// How a project installs its workspace dependencies: as links to the
/// members' folders (the default), or as copies of their files in the store
/// ("injected"), which the project resolves like registry packages, with its
/// own instances of their peers.
///
/// A dependency is injected when the workspace sets
/// `injectWorkspacePackages: true` (in `pnpm-workspace.yaml`, or as
/// `lpm.injectWorkspacePackages` in the workspace root's `package.json`,
/// which wins), or when the project's `dependenciesMeta.<name>.injected` is
/// `true`. `injected: false` doesn't opt a dependency out of the workspace
/// setting. A dependency the project declares with `link:` is always a link.
/// These match pnpm's `injectWorkspacePackages` and
/// `dependenciesMeta.*.injected`.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceInjection<'a> {
    inject_all: bool,
    consumer: &'a PackageJson,
}

impl<'a> WorkspaceInjection<'a> {
    /// The injection the project `consumer` gets in the workspace whose root
    /// manifest, with `pnpm-workspace.yaml` merged in, is `workspace_root`.
    pub fn new(workspace_root: &PackageJson, consumer: &'a PackageJson) -> Self {
        Self {
            inject_all: workspace_root.inject_workspace_packages(),
            consumer,
        }
    }

    /// Whether every workspace dependency, at any depth, is injected.
    #[inline]
    pub fn injects_all(&self) -> bool {
        self.inject_all
    }

    /// Whether the project injects none of its workspace dependencies.
    pub fn is_none(&self) -> bool {
        !self.inject_all
            && !self
                .consumer
                .dependencies_meta
                .values()
                .any(|meta| meta.injected)
    }

    /// Whether the project installs the workspace member it depends on, or
    /// peers on, under `name` as a copy.
    pub fn injects(&self, name: &str) -> bool {
        if self
            .consumer
            .declared_dependency_spec(name)
            .is_some_and(|spec| spec.starts_with("link:"))
        {
            return false;
        }
        self.inject_all
            || self
                .consumer
                .dependencies_meta
                .get(name)
                .is_some_and(|meta| meta.injected)
    }
}

/// Untyped capture of the `pnpm` namespace in `package.json`.
///
/// Each subfield is `serde_json::Value` so the parser is permissive:
/// any shape pnpm supports today (object-of-strings for overrides,
/// nested catalog refs, etc.) deserializes successfully and is
/// classified later by the planner / compat-gap helper.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct PnpmRaw {
    /// `pnpm.overrides` — string values are translatable to LPM's
    /// override grammar; other shapes are surfaced as structured
    /// migrate-time errors.
    #[serde(default)]
    pub overrides: serde_json::Value,

    /// `pnpm.patchedDependencies` — captured raw so the install-time
    /// detection helper can warn "you have pnpm patches that LPM isn't
    /// honoring." The migrate translator reads this field to produce
    /// `lpm.patchedDependencies` entries.
    #[serde(default, rename = "patchedDependencies")]
    pub patched_dependencies: serde_json::Value,

    /// `pnpm.allowUnusedPatches` — mirrored into `lpm.allowUnusedPatches` during migration.
    #[serde(default, rename = "allowUnusedPatches")]
    pub allow_unused_patches: Option<bool>,

    /// `pnpm.peerDependencyRules` — captured raw so the migrate
    /// translator can parse the three sub-keys (`ignoreMissing`,
    /// `allowedVersions`, `allowAny`) and so the install-time +
    /// `lpm doctor` drift detection can warn when entries here
    /// aren't mirrored under `lpm.peerDependencyRules`.
    #[serde(default, rename = "peerDependencyRules")]
    pub peer_dependency_rules: serde_json::Value,

    /// `pnpm.auditConfig` — captured raw so `lpm doctor` drift detection
    /// and `lpm migrate` can translate `ignoreGhsas` / `ignoreCves` into
    /// `lpm.audit.ignore`.
    #[serde(default, rename = "auditConfig")]
    pub audit_config: serde_json::Value,

    /// `pnpm.packageExtensions` — captured raw so `lpm doctor` drift detection
    /// and `lpm migrate` can translate entries into `lpm.packageExtensions`.
    #[serde(default, rename = "packageExtensions")]
    pub package_extensions: serde_json::Value,
}

/// The `"bin"` field in package.json can be a string or an object.
///
/// - String form: `"bin": "./cli.js"` — name defaults to package name
/// - Object form: `"bin": { "my-cmd": "./cli.js", "other": "./other.js" }`
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinConfig {
    /// Single binary: `"bin": "./cli.js"` — command name = package name.
    Single(String),
    /// Multiple binaries: `"bin": { "cmd": "./path.js" }`.
    Map(HashMap<String, String>),
}

impl<'de> Deserialize<'de> for BinConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        bin_config_from_value(&value)
            .ok_or_else(|| serde::de::Error::custom("expected string or object for bin"))
    }
}

pub fn normalize_bin_command_name(raw: &str) -> &str {
    if let Some(after_at) = raw.strip_prefix('@')
        && let Some((scope, cmd)) = after_at.split_once('/')
        && !scope.is_empty()
        && !scope.contains('\\')
        && !scope.contains("..")
        && !cmd.is_empty()
        && !cmd.contains('/')
        && !cmd.contains('\\')
        && cmd != "."
        && cmd != ".."
    {
        return cmd;
    }
    raw
}

pub fn normalize_bin_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if matches!(
        Path::new(trimmed).components().next(),
        Some(std::path::Component::Prefix(_))
    ) {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized
        .split('/')
        .find(|seg| !seg.is_empty())
        .is_some_and(|first| first.contains(':'))
    {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.first().is_some_and(|first| first.contains(':')) {
        return None;
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

pub fn directories_bin_entries(pkg_dir: &Path, dir_rel: &str) -> Vec<(String, String)> {
    let normalized = dir_rel.trim().replace('\\', "/");
    let mut rel_path = std::path::PathBuf::new();
    let mut portable_segments = Vec::new();
    for component in Path::new(&normalized).components() {
        match component {
            std::path::Component::Normal(seg) => {
                let Some(seg_str) = seg.to_str() else {
                    return Vec::new();
                };
                rel_path.push(seg);
                portable_segments.push(seg_str);
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => return Vec::new(),
        }
    }
    if portable_segments.is_empty() {
        return Vec::new();
    }
    let mut current = pkg_dir.to_path_buf();
    for segment in &portable_segments {
        current.push(segment);
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            return Vec::new();
        };
        if !meta.is_dir() || lpm_common::is_symlink_or_junction(&meta) {
            return Vec::new();
        }
    }
    let Ok(read_dir) = std::fs::read_dir(&current) else {
        return Vec::new();
    };
    let dir_prefix = portable_segments.join("/");
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.is_empty() || name_str.starts_with('.') {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_file() || lpm_common::is_symlink_or_junction(&meta) {
            continue;
        }
        entries.push((name_str.to_string(), format!("{dir_prefix}/{name_str}")));
    }
    entries.sort_unstable();
    entries
}

impl BinConfig {
    /// Resolve bin entries into (command_name, script_path) pairs.
    /// For the `Single` variant, `package_name` is used as the command name.
    pub fn entries(&self, package_name: &str) -> Vec<(String, String)> {
        match self {
            BinConfig::Single(path) => {
                if path.is_empty() {
                    return Vec::new();
                }
                let cmd_name = normalize_bin_command_name(package_name);
                vec![(cmd_name.to_string(), path.clone())]
            }
            BinConfig::Map(map) => {
                let mut raw_entries: Vec<(&String, &String)> =
                    map.iter().filter(|(_, v)| !v.is_empty()).collect();
                raw_entries.sort_unstable_by_key(|(a, _)| *a);
                let mut resolved: std::collections::BTreeMap<String, (bool, String)> =
                    std::collections::BTreeMap::new();
                for (k, v) in raw_entries {
                    let cmd = normalize_bin_command_name(k).to_string();
                    let is_exact = cmd == *k;
                    match resolved.get(&cmd) {
                        Some((existing_exact, _)) if *existing_exact && !is_exact => {}
                        _ => {
                            resolved.insert(cmd, (is_exact, v.clone()));
                        }
                    }
                }
                resolved
                    .into_iter()
                    .map(|(cmd, (_, path))| (cmd, path))
                    .collect()
            }
        }
    }
}

/// Workspaces field can be an array of globs or an object with "packages" field.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum WorkspacesConfig {
    /// Simple array of glob patterns: `["packages/*", "apps/*"]`
    Globs(Vec<String>),
    /// Object form: `{ "packages": ["packages/*"] }`
    Object {
        #[serde(default)]
        packages: Vec<String>,
    },
}

impl WorkspacesConfig {
    pub fn patterns(&self) -> &[String] {
        match self {
            Self::Globs(globs) => globs,
            Self::Object { packages } => packages,
        }
    }
}

/// LPM-specific config in package.json `"lpm"` key.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct LpmConfig {
    /// Dependency isolation strictness: "strict", "warn", or "loose".
    #[serde(default, rename = "strictDeps")]
    pub strict_deps: Option<String>,

    /// node_modules linker mode: `"isolated"` (default, pnpm-style) or
    /// `"hoisted"` (npm-style). Validated against
    /// `lpm_linker::LinkerMode::parse_str` at install time — unknown values
    /// fail loudly rather than silently falling back.
    #[serde(default)]
    pub linker: Option<String>,

    /// When `true`, disables the hidden private fallback directory
    /// `node_modules/.lpm/node_modules/` so packages can only resolve
    /// explicitly declared dependencies and peers.
    #[serde(default, rename = "strictHoist")]
    pub strict_hoist: Option<bool>,

    /// Virtual store placement for `linked` and `isolated` linker modes:
    /// `"local"` (default `node_modules/.lpm/`) or `"global"`
    /// (`~/.lpm/store/v2/links/`).
    #[serde(default, rename = "virtualStore")]
    pub virtual_store: Option<String>,

    /// Packages trusted to run lifecycle scripts (postinstall, etc).
    ///
    /// Schema migration: this field accepts BOTH the legacy `Vec<String>` form
    /// (`["esbuild", "sharp"]`) AND the rich map form
    /// (`{"esbuild@0.25.1": {"integrity": "...", "scriptHash": "..."}}`).
    /// See [`TrustedDependencies`] for the discriminant rules and migration semantics.
    #[serde(default, rename = "trustedDependencies")]
    pub trusted_dependencies: TrustedDependencies,

    /// Minimum release age in seconds before install is allowed (default: 0, disabled).
    #[serde(default, rename = "minimumReleaseAge")]
    pub minimum_release_age: Option<u64>,

    /// Exact package names exempted from the minimum release age gate.
    #[serde(default, rename = "minimumReleaseAgeExclude")]
    pub minimum_release_age_exclude: Vec<String>,

    /// Scope of the minimum release age gate: `"direct"` (default) or
    /// `"strict"` (direct and transitive dependencies).
    #[serde(default, rename = "minimumReleaseAgePolicy")]
    pub minimum_release_age_policy: Option<String>,

    /// Repository-level attempts to allow unverifiable release-age registries
    /// are rejected at config resolution time; only user and managed configs
    /// may declare this allowlist.
    #[serde(
        default,
        rename = "minimumReleaseAgeAllowUnverifiableRegistries",
        alias = "minimum-release-age-allow-unverifiable-registries",
        skip_serializing
    )]
    pub minimum_release_age_allow_unverifiable_registries: Option<serde_json::Value>,

    /// Whether `engines.lpm` and `engines.node` constraints from the
    /// workspace root are enforced. Default `true` (enforced) when
    /// unset.
    ///
    /// Read by [`crate::engine_check`] in `lpm-cli` (via the workspace
    /// root manifest only — member values are not consulted, matching
    /// the "root manifest is the gate" model documented in the
    /// `engines enforcement` section of the install docs).
    #[serde(default, rename = "engineStrict")]
    pub engine_strict: Option<bool>,

    /// LPM-native overrides location, declared inside the `"lpm"` section
    /// so package authors can keep all LPM-aware config grouped together.
    ///
    /// Map of selector → target version/range. Selectors support:
    /// - `"foo"` — every instance of `foo`
    /// - `"foo@<1.0.0"` — instances whose natural version satisfies the range
    /// - `"baz>foo"` / `"baz>foo@1"` — instances reached through `baz`
    ///
    /// On conflict with the top-level `overrides` / `resolutions`
    /// fields, `lpm.overrides` wins. Multi-segment paths
    /// (`a>b>c`) are rejected at parse time as a hard error — see
    /// [`lpm_resolver::OverrideError`] for the full validation rules.
    #[serde(default)]
    pub overrides: HashMap<String, String>,

    /// Local-only patches applied to packages after install.
    ///
    /// Keys may be exact pins (`"lodash@4.17.21"`), semver ranges
    /// (`"lodash@^4.17.0"`, `"lodash@4.x"`), or bare package names (`"lodash"`,
    /// `"@scope/pkg"`). Exact pins record `originalIntegrity` in `package.json`;
    /// range and unversioned selectors bind per-version baseline integrities in
    /// `lpm.lock`.
    #[serde(default, rename = "patchedDependencies")]
    pub patched_dependencies: HashMap<String, PatchedDependencyEntry>,

    /// When `true`, declared `lpm.patchedDependencies` selectors that match no
    /// installed package emit a warning instead of failing the install.
    /// Patch file path safety and SHA-256 checksums are still validated.
    #[serde(default, rename = "allowUnusedPatches")]
    pub allow_unused_patches: Option<bool>,

    /// Packages this project's tools write into, by name or with a trailing
    /// `*` (`"@scope/*"`, `"*"`). The project gets its own copy of each
    /// instead of the one it would share with other projects on this
    /// machine. Members of a workspace add the root's list to their own and
    /// share the copies.
    #[serde(default, rename = "unsharedPackages")]
    pub unshared_packages: Vec<String>,

    /// Peer-dependency rules for the resolver. Uses the
    /// `pnpm.peerDependencyRules` shape verbatim so `lpm migrate` can
    /// translate without value transformation.
    ///
    /// Three independent sub-keys; each addresses a distinct
    /// peer-dependency complaint:
    ///
    /// - **`ignoreMissing`** — names (or glob patterns) whose
    ///   missing-peer warnings are suppressed. Use when a peer is
    ///   intentionally optional.
    /// - **`allowedVersions`** — selector → widened version range.
    ///   When the resolved peer's version doesn't satisfy the
    ///   package's declared `peerDependencies` range, this widened
    ///   range is tested as a fallback. **Selector grammar mirrors
    ///   [`LpmConfig::overrides`]:** `"react"` (any consumer),
    ///   `"foo>react"` (peer of foo), `"foo@^2>react"` (peer of foo
    ///   whose version satisfies `^2`), and the scoped variants.
    ///   Multi-segment paths and ambiguous bare-name-with-version
    ///   forms (`"foo@2"` without `>`) are rejected at compile
    ///   time. Glob patterns are NOT accepted here — use the
    ///   structured selector grammar instead.
    /// - **`allowAny`** — names (or glob patterns). When the resolved
    ///   peer is in the tree at any version, the version-mismatch
    ///   warning for matched names is suppressed. Does NOT suppress
    ///   missing-peer warnings (use `ignoreMissing` for that).
    ///
    /// **Fail-closed at install time.** Any unparseable selector key
    /// or widened range in `allowedVersions` aborts the install with
    /// `LpmError::PackageJson`, naming the offending entry — same posture
    /// as `lpm.overrides`. Migrate validates pnpm-side keys via the
    /// same parser before any disk mutation, so the two surfaces
    /// can never disagree on what's accepted.
    ///
    /// See [`PeerDependencyRules`] for the on-disk shape and
    /// [`lpm_resolver::CompiledPeerRules`] for the runtime matcher.
    #[serde(default, rename = "peerDependencyRules")]
    pub peer_dependency_rules: PeerDependencyRules,

    /// Eager peer auto-install opt-out.
    ///
    /// When `true` (or unset), missing non-optional peer dependencies
    /// are automatically promoted to ambient root-scoped installs by
    /// the resolver. When `false`, missing peers use warn-only semantics:
    /// the post-resolve
    /// [`lpm_resolver::check_unmet_peers`] pass surfaces them as
    /// `PeerWarning`s and the user manually adds them to
    /// `dependencies`.
    ///
    /// **Default is `true` (auto-install on)** — beta-default favors
    /// the eager model so peer-declaring packages "just work" without
    /// the user having to re-read the install log to find missing
    /// names. Set to `false` for warn-only peer handling.
    ///
    /// Precedence (resolved in `install.rs`):
    ///   `package.json > lpm > autoInstallPeers`
    ///   → `~/.lpm/config.toml > auto-install-peers`
    ///   → default (`true`).
    ///
    /// Optional peers (`peerDependenciesMeta.<name>.optional = true`)
    /// are NEVER auto-installed regardless of this flag — the manifest
    /// author opted out of the dependency entirely.
    #[serde(default, rename = "autoInstallPeers")]
    pub auto_install_peers: Option<bool>,

    /// Whether workspace resolution merges peer-dependent package instances
    /// that differ only by conflict-free optional peers (default `true`,
    /// matching pnpm's `dedupePeerDependents`).
    ///
    /// Precedence:
    ///   `package.json > lpm > dedupePeerDependents` (project, then workspace root)
    ///   → `.npmrc` `dedupe-peer-dependents`
    ///   → `~/.lpm/config.toml > dedupe-peer-dependents`
    ///   → default (`true`).
    #[serde(default, rename = "dedupePeerDependents")]
    pub dedupe_peer_dependents: Option<bool>,

    /// Fail installs when peer-dependency warnings or best-effort peer
    /// conflicts are detected.
    ///
    /// Default is `false`, preserving LPM's warn-only behavior. Set `true`
    /// for CI or strict compatibility runs that should reject missing peers,
    /// incompatible resolved peer versions, and peer-conflict fallback
    /// selections.
    ///
    /// Precedence (resolved in `install.rs`):
    ///   CLI `--strict-peer-dependencies` / `--no-strict-peer-dependencies`
    ///   → `package.json > lpm > strictPeerDependencies`
    ///   → `~/.lpm/config.toml > strict-peer-dependencies`
    ///   → default (`false`).
    #[serde(default, rename = "strictPeerDependencies")]
    pub strict_peer_dependencies: Option<bool>,

    /// Controls whether `lpm install <pkg>` saves matching dependencies
    /// through the root default catalog.
    #[serde(default, rename = "catalogMode")]
    pub catalog_mode: Option<CatalogMode>,

    /// Removes catalog entries no root/member manifest references after install.
    #[serde(default, rename = "cleanupUnusedCatalogs")]
    pub cleanup_unused_catalogs: Option<bool>,

    /// Installs every workspace dependency as a copy of the member's files
    /// rather than a link to its folder (see [`WorkspaceInjection`]). Read
    /// from the workspace root's manifest only; wins over
    /// `injectWorkspacePackages` in `pnpm-workspace.yaml`.
    #[serde(default, rename = "injectWorkspacePackages")]
    pub inject_workspace_packages: Option<bool>,

    /// Script names after which `lpm run` refreshes the copies of the
    /// member it ran in that other projects of the workspace install
    /// (`injected` dependencies). Read from the workspace root's manifest
    /// only; wins over `syncInjectedDepsAfterScripts` in
    /// `pnpm-workspace.yaml`.
    #[serde(default, rename = "syncInjectedDepsAfterScripts")]
    pub sync_injected_deps_after_scripts: Option<Vec<String>>,

    /// Named dependency query assertions evaluated by `lpm query --check`
    /// and surfaced in `lpm doctor --all`.
    ///
    /// Kept as a raw JSON value during manifest parsing so malformed
    /// containers, typos, or future rule fields do not break unrelated
    /// commands (`lpm install`, `lpm run`, workspace discovery);
    /// [`parse_named_queries_object`] and [`parse_named_query_config`] enforce
    /// the strict schema when queries are evaluated.
    #[serde(default, deserialize_with = "deserialize_present_json_value")]
    pub queries: Option<serde_json::Value>,

    /// Advisory ignore configuration evaluated by `lpm audit`, `lpm audit fix`,
    /// and `lpm doctor`. Kept as raw JSON so malformed entries fail closed when
    /// audited without breaking unrelated commands.
    #[serde(default, deserialize_with = "deserialize_present_json_value")]
    pub audit: Option<serde_json::Value>,

    /// Additive dependency and peer-metadata extensions applied to third-party
    /// packages during dependency resolution. Kept as raw JSON during manifest
    /// deserialization so malformed entries fail closed during resolution and
    /// migration without breaking unrelated commands.
    #[serde(
        default,
        rename = "packageExtensions",
        deserialize_with = "deserialize_present_json_value"
    )]
    pub package_extensions: Option<serde_json::Value>,

    /// Raw `packageExtensions` value loaded from `pnpm-workspace.yaml` so both
    /// YAML and `package.json` sources are validated independently before merge.
    #[serde(skip)]
    pub workspace_yaml_package_extensions: Option<serde_json::Value>,

    /// Controls dependency freshness verification before running scripts or
    /// local tools (`off` | `false` | `warn` | `error` | `prompt` | `install`).
    /// Kept as raw JSON so malformed values fail closed when evaluated without
    /// breaking unrelated commands.
    #[serde(
        default,
        rename = "verifyDepsBeforeRun",
        deserialize_with = "deserialize_present_json_value"
    )]
    pub verify_deps_before_run: Option<serde_json::Value>,

    /// Direct-dependency version selection strategy (`highest` | `lowest-direct`).
    /// Kept as raw JSON so malformed values fail closed when evaluated without
    /// breaking unrelated commands.
    #[serde(
        default,
        rename = "resolutionMode",
        deserialize_with = "deserialize_present_json_value"
    )]
    pub resolution_mode: Option<serde_json::Value>,

    /// Lifecycle script execution policy (`deny` | `allow` | `triage`).
    /// Kept as raw JSON so malformed values fail closed when evaluated by
    /// `ScriptPolicyConfig`.
    #[serde(
        default,
        rename = "scriptPolicy",
        deserialize_with = "deserialize_present_json_value"
    )]
    pub script_policy: Option<serde_json::Value>,

    /// Optional triage advisor command or provider override under `lpm.triageAdvisor`.
    #[serde(
        default,
        rename = "triageAdvisor",
        deserialize_with = "deserialize_present_json_value"
    )]
    pub triage_advisor: Option<serde_json::Value>,

    /// Nested lifecycle script policy settings under `lpm.scripts`.
    #[serde(default, deserialize_with = "deserialize_present_json_value")]
    pub scripts: Option<serde_json::Value>,
}

fn deserialize_present_json_value<'de, D>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

/// One entry in `package.json > lpm > queries`.
///
/// Accepts either a shorthand selector string (which defaults to expecting
/// `0` matches) or a structured [`NamedQueryRule`] object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum NamedQueryConfig {
    Shorthand(String),
    Detailed(NamedQueryRule),
}

impl NamedQueryConfig {
    pub fn selector(&self) -> &str {
        match self {
            Self::Shorthand(selector) => selector.as_str(),
            Self::Detailed(rule) => rule.selector.as_str(),
        }
    }

    pub fn expect(&self) -> &str {
        match self {
            Self::Shorthand(_) => "0",
            Self::Detailed(rule) => rule.expect.as_deref().unwrap_or("0"),
        }
    }

    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Shorthand(_) => None,
            Self::Detailed(rule) => rule.message.as_deref(),
        }
    }

    pub fn from_lockfile(&self) -> bool {
        match self {
            Self::Shorthand(_) => false,
            Self::Detailed(rule) => rule.from_lockfile,
        }
    }
}

/// Structured rule object inside `package.json > lpm > queries`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamedQueryRule {
    pub selector: String,
    #[serde(default)]
    pub expect: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub from_lockfile: bool,
}

/// Extract the JSON object from `package.json > lpm > queries`, rejecting
/// non-object containers (`null`, arrays, strings, etc.) when queries are
/// evaluated.
pub fn parse_named_queries_object(
    raw: Option<&serde_json::Value>,
) -> Result<Option<&serde_json::Map<String, serde_json::Value>>, String> {
    match raw {
        None => Ok(None),
        Some(serde_json::Value::Object(map)) => Ok(Some(map)),
        Some(_) => Err(
            "invalid `package.json > lpm > queries`: expected a JSON object mapping check names to rules"
                .to_owned(),
        ),
    }
}

/// Strictly parse one `package.json > lpm > queries` entry.
pub fn parse_named_query_config(
    name: &str,
    value: &serde_json::Value,
) -> Result<NamedQueryConfig, String> {
    if let Some(shorthand) = value.as_str() {
        return Ok(NamedQueryConfig::Shorthand(shorthand.to_owned()));
    }
    if value.is_object() {
        let rule: NamedQueryRule = serde_json::from_value(value.clone())
            .map_err(|err| format!("invalid configuration for named query `{name}`: {err}"))?;
        return Ok(NamedQueryConfig::Detailed(rule));
    }
    Err(format!(
        "invalid configuration for named query `{name}`: expected a selector string or rule object"
    ))
}

/// Save policy for dependencies that have a matching default catalog entry.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CatalogMode {
    Manual,
    Prefer,
    Strict,
}

/// `package.json :: lpm.peerDependencyRules` — peer-dep behavior
/// rules consumed by the resolver's post-resolution peer-warning
/// pass.
///
/// Uses the `pnpm.peerDependencyRules` shape so `lpm migrate` can translate
/// without value transformation. See the
/// [`LpmConfig::peer_dependency_rules`] field doc for per-sub-key
/// semantics.
///
/// All three fields default to empty — a missing
/// `lpm.peerDependencyRules` block is the same as one with all
/// three lists/maps empty (no rules applied).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct PeerDependencyRules {
    /// Names (or glob patterns) whose missing-peer warnings are
    /// suppressed. `["@babel/*", "react"]` suppresses missing
    /// warnings for any package in the `@babel` scope plus the
    /// literal `react`.
    #[serde(default, rename = "ignoreMissing")]
    pub ignore_missing: Vec<String>,

    /// Map of selector → widened version range. When the declared
    /// peer range isn't satisfied by the resolved version, this
    /// widened range is tried as a fallback.
    ///
    /// **Selector grammar (same as [`LpmConfig::overrides`])**:
    ///
    /// | Key form | Matches |
    /// | --- | --- |
    /// | `"react"` | any peer named `react`, regardless of consumer |
    /// | `"@scope/foo"` | scoped peer name, any consumer |
    /// | `"foo>react"` | `react` peer of `foo` (any version of foo) |
    /// | `"foo@^2>react"` | `react` peer of `foo` whose version satisfies `^2` |
    /// | `"@scope/foo@^2>react"` | scoped parent + version range |
    ///
    /// Examples:
    ///
    /// - `"react": "16 || 17 || 18"` widens every react peer to
    ///   accept those three majors.
    /// - `"foo@^2>react": "17"` only widens the rule for foo@^2's
    ///   react peer; foo@1 keeps the original range.
    ///
    /// Multi-segment paths (`a>b>c`) and standalone version
    /// qualifiers on bare keys (`"foo@2"` without `>`) are rejected
    /// at compile time. Glob patterns (`@scope/*`) are NOT accepted
    /// here — use the structured selector grammar above.
    #[serde(default, rename = "allowedVersions")]
    pub allowed_versions: HashMap<String, String>,

    /// Names (or glob patterns) whose version-mismatch warnings are
    /// suppressed when the peer is in the tree. The peer must
    /// still be present — `allowAny` does NOT suppress missing-peer
    /// warnings (combine with `ignoreMissing` if you want both).
    ///
    /// Example: `allowAny: ["@babel/*"]` suppresses every
    /// "@babel/foo declares peer @babel/core@^7.20 but @babel/core@7.5
    /// resolved" warning across the babel ecosystem.
    #[serde(default, rename = "allowAny")]
    pub allow_any: Vec<String>,
}

impl PeerDependencyRules {
    /// `true` iff every list/map is empty — a no-op rule set.
    pub fn is_empty(&self) -> bool {
        self.ignore_missing.is_empty()
            && self.allowed_versions.is_empty()
            && self.allow_any.is_empty()
    }
}

/// `package.json :: lpm.patchedDependencies` map value.
///
/// Records the patch file path (relative to the `package.json` directory)
/// and the integrity binding to the store baseline the patch was generated
/// against.
///
/// On disk:
///
/// ```json
/// "lpm": {
///   "patchedDependencies": {
///     "lodash@4.17.21": {
///       "path": "patches/lodash@4.17.21.patch",
///       "originalIntegrity": "sha512-aBcDeFg=="
///     }
///   }
/// }
/// ```
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct PatchedDependencyEntry {
    /// Path to the `.patch` file, relative to the directory of the
    /// `package.json` that declares this entry. Always uses
    /// forward-slash separators on disk for cross-platform stability —
    /// the patch engine joins it with the project dir using
    /// [`std::path::Path::join`], which handles forward slashes on
    /// Windows correctly.
    pub path: String,

    /// SRI integrity hash (`sha512-<base64>`) of the store entry an exact-pin
    /// patch was authored against. Required for exact pins (`name@1.2.3`);
    /// omitted for range and unversioned selectors whose per-version baseline
    /// integrities are bound in `lpm.lock`.
    #[serde(
        default,
        rename = "originalIntegrity",
        skip_serializing_if = "Option::is_none"
    )]
    pub original_integrity: Option<String>,
}

pub fn read_package_json(path: &Path) -> Result<PackageJson, WorkspaceError> {
    let (content, _) =
        lpm_common::read_text_regular_file_capped_with_metadata(path, CONFIG_FILE_SIZE_CAP_BYTES)
            .map_err(map_manifest_read_error)?;

    serde_json::from_str(strip_utf8_bom_str(&content))
        .map_err(|e| WorkspaceError::Parse(format!("failed to parse {}: {e}", path.display())))
}

/// Pair of maps returned by [`read_peer_dependencies`].
pub type PeerDepsResult = (HashMap<String, String>, HashMap<String, PeerDependencyMeta>);

/// Read only `peerDependencies` and `peerDependenciesMeta` from a `package.json`.
///
/// Parses through `serde_json::Value` so duplicate keys and non-string
/// peer-dependency values in third-party manifests don't reject the whole
/// scan. Callers should byte-scan first when they are on hot paths.
pub fn read_peer_dependencies(path: &Path) -> Result<PeerDepsResult, WorkspaceError> {
    let content =
        read_file_capped(path, CONFIG_FILE_SIZE_CAP_BYTES).map_err(map_manifest_read_error)?;
    parse_peer_dependencies(&content)
        .map_err(|e| WorkspaceError::Parse(format!("failed to parse {}: {e}", path.display())))
}

fn map_manifest_read_error(error: BoundedReadError) -> WorkspaceError {
    match error {
        BoundedReadError::NotFound { path } => WorkspaceError::NotFound(path.display().to_string()),
        other => WorkspaceError::Io(other.to_string()),
    }
}

/// Parse peer-dependency info from already-read JSON bytes.
///
/// Streams directly over the JSON tokens without allocating a `serde_json::Value`
/// DOM for unrelated fields, while preserving last-wins duplicate-key semantics
/// and skipping non-string entries in third-party manifests. Callers that first
/// byte-scan for `b"peerDependencies"` before calling this can skip the parse
/// entirely for packages with no peer deps.
pub fn parse_peer_dependencies(content: &[u8]) -> Result<PeerDepsResult, WorkspaceError> {
    let text = std::str::from_utf8(strip_utf8_bom_bytes(content))
        .map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))?;
    let parsed: StreamedPeerDeps = serde_json::from_str(text)
        .map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))?;
    Ok((parsed.peers, parsed.meta))
}

/// Parse the `peerDependencies` that a package's own dependencies don't shadow.
///
/// A peer the same manifest also lists in `dependencies` or
/// `optionalDependencies` is provided by that dependency, as the resolver
/// treats it, so it and its `peerDependenciesMeta` entry are left out.
pub fn parse_unshadowed_peer_dependencies(
    content: &[u8],
) -> Result<PeerDepsResult, WorkspaceError> {
    let text = std::str::from_utf8(strip_utf8_bom_bytes(content))
        .map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))?;
    let mut parsed: StreamedUnshadowedPeerDeps = serde_json::from_str(text)
        .map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))?;
    for name in parsed.deps.iter().chain(&parsed.optional_deps) {
        parsed.peers.remove(name.as_ref());
        parsed.meta.remove(name.as_ref());
    }
    Ok((parsed.peers, parsed.meta))
}

struct LossyStringMap(HashMap<String, String>);

impl<'de> Deserialize<'de> for LossyStringMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyStringMap;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object or ignored value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if let Some(value) = map.next_value::<LossyOptionalString>()?.0 {
                        entries.insert(key, value);
                    } else {
                        entries.remove(&key);
                    }
                }
                Ok(LossyStringMap(entries))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyStringMap(HashMap::new()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyStringMap(HashMap::new()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LossyStringKeySet<'de>(std::collections::HashSet<std::borrow::Cow<'de, str>>);

impl<'de> Deserialize<'de> for LossyStringKeySet<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyStringKeySet<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object or ignored value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut keys = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    if map.next_value::<IsJsonString>()?.0 {
                        keys.insert(key.0);
                    } else {
                        keys.remove(&key.0);
                    }
                }
                Ok(LossyStringKeySet(keys))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyStringKeySet(std::collections::HashSet::new()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct IsJsonString(bool);

impl<'de> Deserialize<'de> for IsJsonString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = IsJsonString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(IsJsonString(true))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(IsJsonString(false))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(IsJsonString(false))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(IsJsonString(false))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LossyOptionalBool(Option<bool>);

impl<'de> Deserialize<'de> for LossyOptionalBool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyOptionalBool;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(Some(value)))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalBool(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyOptionalBool(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(LossyOptionalBool(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LossyPeerMetaEntry(Option<PeerDependencyMeta>);

impl<'de> Deserialize<'de> for LossyPeerMetaEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyPeerMetaEntry;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a peerDependenciesMeta entry")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut optional = false;
                let mut invalid_optional = false;
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    if key.0.as_ref() == "optional" {
                        match map.next_value::<LossyOptionalBool>()?.0 {
                            Some(flag) => {
                                optional = flag;
                                invalid_optional = false;
                            }
                            None => invalid_optional = true,
                        }
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                if invalid_optional {
                    Ok(LossyPeerMetaEntry(None))
                } else {
                    Ok(LossyPeerMetaEntry(Some(PeerDependencyMeta { optional })))
                }
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaEntry(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                // Match serde's derived struct seq deserializer: `[]` -> `optional: false`,
                // `[bool]` -> `optional: bool`, anything else -> ignored (`None`).
                let first = seq.next_element::<LossyOptionalBool>()?;
                let has_second = seq.next_element::<serde::de::IgnoredAny>()?.is_some();
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                if has_second {
                    return Ok(LossyPeerMetaEntry(None));
                }
                match first {
                    None => Ok(LossyPeerMetaEntry(Some(PeerDependencyMeta {
                        optional: false,
                    }))),
                    Some(LossyOptionalBool(Some(optional))) => {
                        Ok(LossyPeerMetaEntry(Some(PeerDependencyMeta { optional })))
                    }
                    Some(LossyOptionalBool(None)) => Ok(LossyPeerMetaEntry(None)),
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LossyPeerMetaMap(HashMap<String, PeerDependencyMeta>);

impl<'de> Deserialize<'de> for LossyPeerMetaMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyPeerMetaMap;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a peerDependenciesMeta map or ignored value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if let Some(meta) = map.next_value::<LossyPeerMetaEntry>()?.0 {
                        entries.insert(key, meta);
                    } else {
                        entries.remove(&key);
                    }
                }
                Ok(LossyPeerMetaMap(entries))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyPeerMetaMap(HashMap::new()))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyPeerMetaMap(HashMap::new()))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Default)]
struct StreamedPeerDeps {
    peers: HashMap<String, String>,
    meta: HashMap<String, PeerDependencyMeta>,
}

impl<'de> Deserialize<'de> for StreamedPeerDeps {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StreamedPeerDeps;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = StreamedPeerDeps::default();
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    match key.0.as_ref() {
                        "peerDependencies" => out.peers = map.next_value::<LossyStringMap>()?.0,
                        "peerDependenciesMeta" => {
                            out.meta = map.next_value::<LossyPeerMetaMap>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StreamedPeerDeps::default())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(StreamedPeerDeps::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Default)]
struct StreamedUnshadowedPeerDeps<'de> {
    peers: HashMap<String, String>,
    meta: HashMap<String, PeerDependencyMeta>,
    deps: std::collections::HashSet<std::borrow::Cow<'de, str>>,
    optional_deps: std::collections::HashSet<std::borrow::Cow<'de, str>>,
}

impl<'de> Deserialize<'de> for StreamedUnshadowedPeerDeps<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StreamedUnshadowedPeerDeps<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = StreamedUnshadowedPeerDeps::default();
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    match key.0.as_ref() {
                        "peerDependencies" => out.peers = map.next_value::<LossyStringMap>()?.0,
                        "peerDependenciesMeta" => {
                            out.meta = map.next_value::<LossyPeerMetaMap>()?.0;
                        }
                        "dependencies" => out.deps = map.next_value::<LossyStringKeySet<'de>>()?.0,
                        "optionalDependencies" => {
                            out.optional_deps = map.next_value::<LossyStringKeySet<'de>>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StreamedUnshadowedPeerDeps::default())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(StreamedUnshadowedPeerDeps::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Lossy lightweight `package.json` projection for workspace `envSchema`
/// contract discovery. Matches [`PackageJson`]'s tolerant field decoding for
/// `name`, `version`, `dependencies`, `optionalDependencies`,
/// `peerDependencies`, and `peerDependenciesMeta` without allocating unrelated
/// manifest sections.
pub fn parse_env_contract_package_json(
    content: &str,
    display_path: &Path,
) -> Result<PackageJson, WorkspaceError> {
    struct EnvContractManifest(PackageJson);
    impl<'de> Deserialize<'de> for EnvContractManifest {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = EnvContractManifest;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a package.json object")
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut pkg = PackageJson::default();
                    while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                        match key.0.as_ref() {
                            "name" => pkg.name = map.next_value::<LossyOptionalString>()?.0,
                            "version" => pkg.version = map.next_value::<LossyOptionalString>()?.0,
                            "dependencies" => {
                                pkg.dependencies = map.next_value::<LossyStringMap>()?.0;
                            }
                            "optionalDependencies" => {
                                pkg.optional_dependencies = map.next_value::<LossyStringMap>()?.0;
                            }
                            "peerDependencies" => {
                                pkg.peer_dependencies = map.next_value::<LossyStringMap>()?.0;
                            }
                            "peerDependenciesMeta" => {
                                pkg.peer_dependencies_meta =
                                    map.next_value::<LossyPeerMetaMap>()?.0;
                            }
                            _ => {
                                let _ = map.next_value::<ValidatedIgnoredJson>()?;
                            }
                        }
                    }
                    Ok(EnvContractManifest(pkg))
                }
            }
            deserializer.deserialize_map(Visitor)
        }
    }

    let parsed: EnvContractManifest =
        serde_json::from_str(strip_utf8_bom_str(content)).map_err(|error| {
            WorkspaceError::Parse(format!(
                "failed to parse {}: {error}",
                display_path.display()
            ))
        })?;
    Ok(parsed.0)
}

/// Best-effort extraction of the `"name"` string field from a malformed
/// `package.json` so plain-range dependency resolution can still detect when
/// an unreadable sibling matches a declared dependency name.
pub(crate) fn extract_lossy_package_name(content: &str) -> Option<String> {
    let text = strip_utf8_bom_str(content);
    let mut rest = text;
    while let Some(idx) = rest.find("\"name\"") {
        let after_key = rest[idx + "\"name\"".len()..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if after_ws.starts_with('"') {
                // Parse just the JSON string literal starting at `after_ws`.
                let mut de = serde_json::Deserializer::from_str(after_ws);
                if let Ok(name) = String::deserialize(&mut de)
                    && !name.is_empty()
                {
                    return Some(name);
                }
            }
        }
        rest = &rest[idx + "\"name\"".len()..];
    }
    None
}

/// Fast byte pre-scan before [`parse_name_and_bin_field`] or [`parse_bin_field`].
///
/// Returns `false` only when the raw JSON bytes cannot contain a `"bin"` key
/// (neither literal `"bin"` nor any `\uXXXX` JSON string escape).
#[inline]
pub fn manifest_bytes_may_contain_bin(content: &[u8]) -> bool {
    let len = content.len();
    let mut i = 0;
    while i + 1 < len {
        match content[i] {
            b'"' if i + 5 <= len && &content[i..i + 5] == b"\"bin\"" => return true,
            b'\\' if content[i + 1] == b'u' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Parse only the `name` and `bin` fields from already-read `package.json` bytes.
///
/// Streams directly over the JSON tokens without allocating a `serde_json::Value`
/// DOM for unrelated fields, while preserving last-wins duplicate-key semantics
/// and skipping non-string entries in third-party manifests. Callers can gate
/// this with [`manifest_bytes_may_contain_bin`] on hot paths.
pub fn parse_name_and_bin_field(
    content: &[u8],
) -> Result<(Option<String>, Option<BinConfig>), WorkspaceError> {
    let parsed = parse_name_and_bin_info(content)?;
    Ok((parsed.name, parsed.bin))
}

pub type ParsedBinEntries = (Option<String>, Vec<(String, String)>);

pub fn parse_bin_entries_for_dir(
    pkg_dir: &Path,
    content: &[u8],
    fallback_name: &str,
) -> Result<ParsedBinEntries, WorkspaceError> {
    let parsed = parse_name_and_bin_info(content)?;
    let pkg_name = parsed.name.as_deref().unwrap_or(fallback_name);
    let entries = if let Some(bin) = parsed.bin {
        bin.entries(pkg_name)
    } else if let Some(dir_rel) = parsed.directories_bin {
        directories_bin_entries(pkg_dir, &dir_rel)
    } else {
        Vec::new()
    };
    Ok((parsed.name, entries))
}

fn parse_name_and_bin_info(content: &[u8]) -> Result<NameAndBin, WorkspaceError> {
    let text = std::str::from_utf8(strip_utf8_bom_bytes(content))
        .map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))?;
    serde_json::from_str(text).map_err(|e| WorkspaceError::Parse(format!("parse error: {e}")))
}

struct NameAndBin {
    name: Option<String>,
    bin: Option<BinConfig>,
    directories_bin: Option<String>,
}

struct LossyOptionalDirectoriesBin(Option<String>);

impl<'de> Deserialize<'de> for LossyOptionalDirectoriesBin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LossyOptionalDirectoriesBin;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a directories object or ignored JSON value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut bin = None;
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    if key.0.as_ref() == "bin" {
                        bin = map.next_value::<LossyOptionalString>()?.0;
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(LossyOptionalDirectoriesBin(bin))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalDirectoriesBin(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyOptionalDirectoriesBin(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct KeyStr<'de>(std::borrow::Cow<'de, str>);

impl<'de> Deserialize<'de> for KeyStr<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeyVisitor;

        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = KeyStr<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object key")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(KeyStr(std::borrow::Cow::Borrowed(value)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(KeyStr(std::borrow::Cow::Owned(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(KeyStr(std::borrow::Cow::Owned(value)))
            }
        }

        deserializer.deserialize_str(KeyVisitor)
    }
}

struct LossyOptionalString(Option<String>);

impl<'de> Deserialize<'de> for LossyOptionalString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LossyStringVisitor;

        impl<'de> serde::de::Visitor<'de> for LossyStringVisitor {
            type Value = LossyOptionalString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(Some(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(Some(value)))
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalString(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyOptionalString(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(LossyOptionalString(None))
            }
        }

        deserializer.deserialize_any(LossyStringVisitor)
    }
}

struct LossyOptionalBinConfig(Option<BinConfig>);

impl<'de> Deserialize<'de> for LossyOptionalBinConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct LossyBinVisitor;

        impl<'de> serde::de::Visitor<'de> for LossyBinVisitor {
            type Value = LossyOptionalBinConfig;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bin string, map, or ignored JSON value")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(Some(BinConfig::Single(
                    value.to_owned(),
                ))))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(Some(BinConfig::Single(value))))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = HashMap::new();
                while let Some(key) = map.next_key::<String>()? {
                    if let Some(target) = map.next_value::<LossyOptionalString>()?.0 {
                        entries.insert(key, target);
                    } else {
                        entries.remove(&key);
                    }
                }
                Ok(LossyOptionalBinConfig(Some(BinConfig::Map(entries))))
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LossyOptionalBinConfig(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(LossyOptionalBinConfig(None))
            }
        }

        deserializer.deserialize_any(LossyBinVisitor)
    }
}

impl<'de> Deserialize<'de> for NameAndBin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NameAndBinVisitor;

        impl<'de> serde::de::Visitor<'de> for NameAndBinVisitor {
            type Value = NameAndBin;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a package.json value")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut name = None;
                let mut bin = None;
                let mut directories_bin = None;
                while let Some(key) = map.next_key::<KeyStr<'de>>()? {
                    match key.0.as_ref() {
                        "name" => name = map.next_value::<LossyOptionalString>()?.0,
                        "bin" => bin = map.next_value::<LossyOptionalBinConfig>()?.0,
                        "directories" => {
                            directories_bin = map.next_value::<LossyOptionalDirectoriesBin>()?.0;
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(NameAndBin {
                    name,
                    bin,
                    directories_bin,
                })
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(NameAndBin {
                    name: None,
                    bin: None,
                    directories_bin: None,
                })
            }
        }

        deserializer.deserialize_any(NameAndBinVisitor)
    }
}

/// Parse only the `bin` field from already-read `package.json` bytes.
///
/// See `create_bin_links_v2` in `lpm-linker` for the canonical call site.
pub fn parse_bin_field(content: &[u8]) -> Result<Option<BinConfig>, WorkspaceError> {
    Ok(parse_name_and_bin_field(content)?.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn create_package_json(dir: &Path, content: &str) {
        fs::write(dir.join("package.json"), content).unwrap();
    }

    fn manifest(json: &str) -> PackageJson {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn dependencies_meta_reads_injected_and_drops_entries_of_other_shapes() {
        let pkg = manifest(
            r#"{
                "name": "app",
                "dependenciesMeta": {
                    "lib": { "injected": true },
                    "other": { "injected": false, "node": "x" },
                    "bad": { "injected": "yes" },
                    "worse": true
                }
            }"#,
        );
        assert_eq!(
            pkg.dependencies_meta.get("lib"),
            Some(&DependencyMeta { injected: true })
        );
        assert_eq!(
            pkg.dependencies_meta.get("other"),
            Some(&DependencyMeta { injected: false })
        );
        assert!(!pkg.dependencies_meta.contains_key("bad"));
        assert!(!pkg.dependencies_meta.contains_key("worse"));
    }

    #[test]
    fn declared_dependency_spec_prefers_optional_then_regular_then_dev_then_peer() {
        let pkg = manifest(
            r#"{
                "optionalDependencies": { "a": "optional" },
                "dependencies": { "a": "regular", "b": "regular" },
                "devDependencies": { "b": "dev", "c": "dev" },
                "peerDependencies": { "c": "peer", "d": "peer" }
            }"#,
        );
        assert_eq!(pkg.declared_dependency_spec("a"), Some("optional"));
        assert_eq!(pkg.declared_dependency_spec("b"), Some("regular"));
        assert_eq!(pkg.declared_dependency_spec("c"), Some("dev"));
        assert_eq!(pkg.declared_dependency_spec("d"), Some("peer"));
        assert_eq!(pkg.declared_dependency_spec("e"), None);
    }

    #[test]
    fn workspace_injection_injects_only_dependencies_the_project_marks() {
        let root = manifest(r#"{ "name": "root" }"#);
        let consumer = manifest(
            r#"{
                "dependencies": { "lib": "workspace:*", "core": "workspace:*" },
                "dependenciesMeta": { "lib": { "injected": true }, "core": { "injected": false } }
            }"#,
        );
        let injection = WorkspaceInjection::new(&root, &consumer);
        assert!(!injection.is_none());
        assert!(!injection.injects_all());
        assert!(injection.injects("lib"));
        assert!(!injection.injects("core"));
        assert!(!injection.injects("unlisted"));
    }

    #[test]
    fn workspace_injection_is_none_without_settings() {
        let root = manifest(r#"{ "name": "root" }"#);
        let consumer = manifest(
            r#"{ "dependencies": { "lib": "workspace:*" }, "dependenciesMeta": { "lib": { "injected": false } } }"#,
        );
        let injection = WorkspaceInjection::new(&root, &consumer);
        assert!(injection.is_none());
        assert!(!injection.injects("lib"));
    }

    #[test]
    fn inject_workspace_packages_injects_every_dependency_even_one_marked_not_injected() {
        let root = manifest(r#"{ "name": "root", "lpm": { "injectWorkspacePackages": true } }"#);
        let consumer = manifest(
            r#"{
                "dependencies": { "lib": "workspace:*", "core": "^1.0.0" },
                "dependenciesMeta": { "core": { "injected": false } }
            }"#,
        );
        let injection = WorkspaceInjection::new(&root, &consumer);
        assert!(injection.injects_all());
        assert!(injection.injects("lib"));
        assert!(injection.injects("core"));
    }

    #[test]
    fn workspace_injection_never_injects_a_link_dependency() {
        let root = manifest(r#"{ "name": "root", "lpm": { "injectWorkspacePackages": true } }"#);
        let consumer = manifest(
            r#"{
                "dependencies": { "lib": "link:../lib" },
                "dependenciesMeta": { "lib": { "injected": true } }
            }"#,
        );
        assert!(!WorkspaceInjection::new(&root, &consumer).injects("lib"));
    }

    #[test]
    fn lpm_config_reads_the_injection_settings() {
        let pkg = manifest(
            r#"{ "lpm": { "injectWorkspacePackages": true, "syncInjectedDepsAfterScripts": ["build", "compile"] } }"#,
        );
        assert!(pkg.inject_workspace_packages());
        assert_eq!(pkg.sync_injected_deps_after_scripts(), ["build", "compile"]);
        let unset = manifest(r#"{ "name": "plain" }"#);
        assert!(!unset.inject_workspace_packages());
        assert!(unset.sync_injected_deps_after_scripts().is_empty());
    }

    #[test]
    fn read_package_json_accepts_utf8_bom_prefixed_manifest() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            "\u{feff}{\"name\":\"bom-prefixed\",\"version\":\"1.0.0\"}",
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();

        assert_eq!(pkg.name.as_deref(), Some("bom-prefixed"));
    }

    #[test]
    fn read_package_json_captures_publish_directory() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{"name":"published-projection","publishConfig":{"directory":"build"}}"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();

        assert_eq!(pkg.publish_config.directory.as_deref(), Some("build"));
    }

    /// Regression test for the rollup plugins fixture. rollup's
    /// `package.json` ships `overrides` with a nested-object value
    /// (`"path-scurry": {"lru-cache": "^11.3.5"}`) — valid npm syntax for
    /// "only override `lru-cache` when `path-scurry` is in scope." The
    /// strict `HashMap<String, String>` deserialization errored on this
    /// shape ("invalid type: map, expected a string"), making the entire
    /// `read_package_json` call fail and silently breaking
    /// `lpm-linker::create_bin_links` (no `node_modules/.bin/rollup`).
    ///
    /// `read_package_json` succeeds: simple string-valued
    /// overrides are kept, nested-object ones are dropped (LPM's
    /// resolver doesn't apply them yet).
    #[test]
    fn read_package_json_keeps_string_overrides_drops_nested_objects() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "fixture-with-nested-overrides",
                "version": "1.0.0",
                "bin": {"some-cli": "./bin/cli.js"},
                "overrides": {
                    "axios": "^1.15.2",
                    "esbuild": ">0.24.2",
                    "path-scurry": {"lru-cache": "^11.3.5"},
                    "vite": "$vite"
                },
                "resolutions": {
                    "lodash": "^4.17.21",
                    "deeply-nested": {"transitive": "1.0.0"}
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json"))
            .expect("nested-object overrides must not block the parse");

        // String-valued overrides are kept.
        assert_eq!(
            pkg.overrides.get("axios").map(String::as_str),
            Some("^1.15.2"),
            "simple overrides must round-trip"
        );
        assert_eq!(
            pkg.overrides.get("esbuild").map(String::as_str),
            Some(">0.24.2")
        );
        assert_eq!(pkg.overrides.get("vite").map(String::as_str), Some("$vite"));

        // Nested-object overrides are excluded from the applied string map.
        assert!(
            !pkg.overrides.contains_key("path-scurry"),
            "nested-object override entry must be dropped"
        );

        // Same handling for resolutions.
        assert_eq!(
            pkg.resolutions.get("lodash").map(String::as_str),
            Some("^4.17.21")
        );
        assert!(!pkg.resolutions.contains_key("deeply-nested"));
        assert_eq!(
            pkg.unsupported_override_values,
            vec![
                "`overrides.path-scurry` (nested object)".to_string(),
                "`resolutions.deeply-nested` (nested object)".to_string(),
            ]
        );

        // Crucially, the rest of the manifest survives — strict parsing
        // rejected the entire manifest before reaching this point.
        let bin = pkg.bin.as_ref().expect("bin must be parsed");
        let entries = bin.entries(pkg.name.as_deref().unwrap());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "some-cli");
    }

    #[test]
    fn read_package_json_tolerates_real_world_duplicate_maps_and_weird_values() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "weird-real-world-manifest",
                "version": "1.0.0",
                "dependencies": {
                    "old-copy": "0.0.1"
                },
                "dependencies": {
                    "react": "^19.0.0",
                    "skip-boolean": false,
                    "skip-object": {"nested": "1.0.0"}
                },
                "devDependencies": {
                    "typescript": "5.9.2",
                    "skip-number": 42
                },
                "peerDependencies": {
                    "@types/node": ">=18",
                    "skip-null": null
                },
                "optionalDependencies": {
                    "fsevents": "^2.3.3",
                    "skip-array": ["^1.0.0"]
                },
                "scripts": {
                    "postinstall": "node setup.js",
                    "skip-script": ["node", "setup.js"]
                },
                "engines": {
                    "node": ">=18",
                    "npm": 10
                },
                "types": ["./dist/index.d.ts"]
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json"))
            .expect("weird but valid npm manifests must not fail the whole parse");

        assert_eq!(pkg.dependencies.len(), 1);
        assert_eq!(
            pkg.dependencies.get("react").map(String::as_str),
            Some("^19.0.0")
        );
        assert!(!pkg.dependencies.contains_key("old-copy"));
        assert!(!pkg.dependencies.contains_key("skip-boolean"));
        assert!(!pkg.dependencies.contains_key("skip-object"));
        assert_eq!(
            pkg.dev_dependencies.get("typescript").map(String::as_str),
            Some("5.9.2")
        );
        assert!(!pkg.dev_dependencies.contains_key("skip-number"));
        assert_eq!(
            pkg.peer_dependencies.get("@types/node").map(String::as_str),
            Some(">=18")
        );
        assert!(!pkg.peer_dependencies.contains_key("skip-null"));
        assert_eq!(
            pkg.optional_dependencies
                .get("fsevents")
                .map(String::as_str),
            Some("^2.3.3")
        );
        assert!(!pkg.optional_dependencies.contains_key("skip-array"));
        assert_eq!(
            pkg.scripts.get("postinstall").map(String::as_str),
            Some("node setup.js")
        );
        assert!(!pkg.scripts.contains_key("skip-script"));
        assert_eq!(pkg.engines.get("node").map(String::as_str), Some(">=18"));
        assert!(!pkg.engines.contains_key("npm"));
    }

    #[test]
    fn read_package_json_preserves_empty_named_catalogs() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "empty-catalog-fixture",
                "version": "1.0.0",
                "catalogs": {
                    "testing": {}
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let testing = pkg
            .catalogs
            .get("testing")
            .expect("empty named catalog must still exist");
        assert!(testing.is_empty());
    }

    #[test]
    fn read_package_json_loads_bun_workspaces_catalog_and_top_level_catalog() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "bun-monorepo",
                "workspaces": {
                    "packages": ["packages/*"],
                    "catalog": {
                        "effect": "^3.14.0",
                        "typescript": "npm:@typescript/typescript6@6.0.2"
                    },
                    "catalogs": {
                        "react19": {
                            "react": "19.1.0"
                        }
                    }
                },
                "catalog": {
                    "zod": "^4.0.0",
                    "effect": "^3.15.0"
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let default = pkg
            .catalogs
            .get("default")
            .expect("default catalog from workspaces.catalog and top-level catalog");
        assert_eq!(default.get("zod").map(String::as_str), Some("^4.0.0"));
        assert_eq!(
            default.get("effect").map(String::as_str),
            Some("^3.15.0"),
            "top-level catalog should take precedence over workspaces.catalog"
        );
        assert_eq!(
            default.get("typescript").map(String::as_str),
            Some("npm:@typescript/typescript6@6.0.2")
        );
        let react19 = pkg
            .catalogs
            .get("react19")
            .expect("named catalog from workspaces.catalogs");
        assert_eq!(react19.get("react").map(String::as_str), Some("19.1.0"));
    }

    #[test]
    fn read_simple_package_json() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "version": "1.0.0",
                "dependencies": {
                    "@lpm.dev/neo.highlight": "^1.0.0",
                    "react": "^19.0.0"
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        assert_eq!(pkg.name.as_deref(), Some("my-app"));
        assert_eq!(pkg.dependencies.len(), 2);
        assert_eq!(pkg.dependencies.get("react").unwrap(), "^19.0.0");
    }

    #[test]
    fn read_package_json_with_lpm_config() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "lpm": {
                    "strictDeps": "strict",
                    "linker": "isolated"
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert_eq!(lpm.strict_deps.as_deref(), Some("strict"));
        assert_eq!(lpm.linker.as_deref(), Some("isolated"));
    }

    /// `lpm.linker` is read as `Option<String>` at deserialization time so
    /// every command that touches `package.json` can be tolerant — the
    /// install pipeline runs `lpm_linker::LinkerMode::parse_str` and rejects
    /// unknown values (including the legacy `"symlink"` alias) loudly. This
    /// test pins that the deserialize layer doesn't enforce, so a stricter
    /// future seam can't accidentally drop the install-time validator and
    /// land a silent fallback again.
    #[test]
    fn lpm_linker_accepts_arbitrary_strings_at_deserialize_layer() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "lpm": { "linker": "symlink" }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let lpm = pkg.lpm.unwrap();
        // Deserialize: tolerant. Validation: install-time.
        assert_eq!(lpm.linker.as_deref(), Some("symlink"));
    }

    /// `lpm.overrides` deserializes as a `HashMap<String, String>`.
    /// The downstream parser (`lpm_resolver::OverrideSet::parse`) does
    /// the validation.
    #[test]
    fn read_package_json_with_lpm_overrides() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "lpm": {
                    "overrides": {
                        "foo": "^2.0.0",
                        "bar@<1.0.0": "1.0.0",
                        "baz>qar@1": "2.0.0"
                    }
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert_eq!(lpm.overrides.len(), 3);
        assert_eq!(lpm.overrides.get("foo").unwrap(), "^2.0.0");
        assert_eq!(lpm.overrides.get("bar@<1.0.0").unwrap(), "1.0.0");
        assert_eq!(lpm.overrides.get("baz>qar@1").unwrap(), "2.0.0");
    }

    /// `lpm.overrides` defaults to an empty map when absent.
    #[test]
    fn read_package_json_with_lpm_no_overrides() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "lpm": {
                    "strictDeps": "strict"
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert!(lpm.overrides.is_empty());
    }

    // ── pnpm-compat detection ────────────────────────────────────────────

    /// `pnpm.overrides` deserializes successfully even when LPM has no
    /// equivalent fields. The struct stays tolerant — we don't reject
    /// unknown shapes at parse time.
    #[test]
    fn read_package_json_captures_pnpm_overrides() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "pnpm": {
                    "overrides": {
                        "lodash": "^4.17.21",
                        "foo>bar": "1.0.0"
                    }
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json")).unwrap();
        let pnpm = pkg.pnpm.expect("pnpm field should deserialize");
        let overrides = pnpm
            .overrides
            .as_object()
            .expect("overrides should be an object");
        assert_eq!(
            overrides.get("lodash").and_then(|v| v.as_str()),
            Some("^4.17.21")
        );
        assert_eq!(
            overrides.get("foo>bar").and_then(|v| v.as_str()),
            Some("1.0.0")
        );
    }

    /// Unknown / object-shaped pnpm.overrides values must not break
    /// parsing. They're surfaced as structured errors at migrate /
    /// install time, not at deserialization.
    #[test]
    fn read_package_json_tolerates_unsupported_pnpm_shapes() {
        let dir = tempfile::tempdir().unwrap();
        create_package_json(
            dir.path(),
            r#"{
                "name": "my-app",
                "pnpm": {
                    "overrides": {
                        "lodash": { "version": "^4.17.21" },
                        "react": null,
                        "vue": ["3.0.0"]
                    },
                    "unknownFutureField": "anything"
                }
            }"#,
        );

        let pkg = read_package_json(&dir.path().join("package.json"))
            .expect("unsupported shapes must not fail parsing");
        let pnpm = pkg.pnpm.expect("pnpm field should still deserialize");
        let overrides = pnpm.overrides.as_object().unwrap();
        assert!(overrides.get("lodash").unwrap().is_object());
        assert!(overrides.get("react").unwrap().is_null());
        assert!(overrides.get("vue").unwrap().is_array());
    }

    #[test]
    fn test_bin_config_single() {
        let json = r#"{"bin": "./cli.js"}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let bin = pkg.bin.unwrap();
        assert!(matches!(bin, BinConfig::Single(ref p) if p == "./cli.js"));
        let entries = bin.entries("mypackage");
        assert_eq!(
            entries,
            vec![("mypackage".to_string(), "./cli.js".to_string())]
        );
    }

    #[test]
    fn test_bin_config_map() {
        let json = r#"{"bin": {"cmd1": "./a.js", "cmd2": "./b.js"}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let bin = pkg.bin.unwrap();
        assert!(matches!(bin, BinConfig::Map(_)));
        let mut entries = bin.entries("ignored");
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], ("cmd1".to_string(), "./a.js".to_string()));
        assert_eq!(entries[1], ("cmd2".to_string(), "./b.js".to_string()));
    }

    #[test]
    fn test_bin_config_scoped_package() {
        let bin = BinConfig::Single("./cli.js".to_string());
        let entries = bin.entries("@scope/pkg");
        assert_eq!(entries, vec![("pkg".to_string(), "./cli.js".to_string())]);
    }

    #[test]
    fn test_bin_config_missing() {
        let json = r#"{"name": "no-bin"}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        assert!(pkg.bin.is_none());
    }

    #[test]
    fn test_bin_config_single_empty_path_filtered() {
        let bin = BinConfig::Single("".to_string());
        let entries = bin.entries("pkg");
        assert!(
            entries.is_empty(),
            "empty path should be filtered out, got: {:?}",
            entries
        );
    }

    #[test]
    fn test_bin_config_map_empty_path_filtered() {
        let bin = BinConfig::Map(HashMap::from([
            ("valid".to_string(), "./ok.js".to_string()),
            ("empty".to_string(), "".to_string()),
        ]));
        let entries = bin.entries("pkg");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], ("valid".to_string(), "./ok.js".to_string()));
    }

    #[test]
    fn test_scripts_deserialization() {
        let json = r#"{"scripts": {"build": "tsc", "test": "vitest"}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        assert_eq!(pkg.scripts.len(), 2);
        assert_eq!(pkg.scripts.get("build").unwrap(), "tsc");
        assert_eq!(pkg.scripts.get("test").unwrap(), "vitest");
    }

    #[test]
    fn test_trusted_dependencies() {
        // The legacy array form must still deserialize cleanly into the
        // Legacy variant (backwards-compat contract).
        let json = r#"{"lpm": {"trustedDependencies": ["pkg-a"]}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let lpm = pkg.lpm.unwrap();
        match lpm.trusted_dependencies {
            TrustedDependencies::Legacy(names) => {
                assert_eq!(names, vec!["pkg-a".to_string()]);
            }
            other => panic!("expected legacy array form to deserialize as Legacy, got: {other:?}"),
        }
    }

    #[test]
    fn test_minimum_release_age() {
        let json = r#"{"lpm": {"minimumReleaseAge": 86400}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert_eq!(lpm.minimum_release_age, Some(86400u64));
    }

    #[test]
    fn test_minimum_release_age_exclude() {
        let json = r#"{"lpm": {"minimumReleaseAgeExclude": ["react", "@scope/pkg"]}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert_eq!(
            lpm.minimum_release_age_exclude,
            vec!["react".to_string(), "@scope/pkg".to_string()]
        );
    }

    #[test]
    fn test_minimum_release_age_policy() {
        let json = r#"{"lpm": {"minimumReleaseAgePolicy": "strict"}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert_eq!(lpm.minimum_release_age_policy.as_deref(), Some("strict"));
    }

    #[test]
    fn missing_field_in_lpm_config_uses_default() {
        // No `trustedDependencies` key at all → field defaults to empty Legacy
        let json = r#"{"lpm": {}}"#;
        let pkg: PackageJson = serde_json::from_str(json).unwrap();
        let lpm = pkg.lpm.unwrap();
        assert!(lpm.trusted_dependencies.is_empty());
        assert!(matches!(
            lpm.trusted_dependencies,
            TrustedDependencies::Legacy(_)
        ));
    }

    #[test]
    fn catalog_mode_deserializes_supported_lpm_values() {
        for (raw, expected) in [
            ("manual", CatalogMode::Manual),
            ("prefer", CatalogMode::Prefer),
            ("strict", CatalogMode::Strict),
        ] {
            let json = format!(r#"{{"lpm": {{"catalogMode": "{raw}"}}}}"#);
            let pkg: PackageJson = serde_json::from_str(&json).unwrap();
            assert_eq!(pkg.lpm.unwrap().catalog_mode, Some(expected));
        }
    }

    #[test]
    fn catalog_mode_rejects_unknown_lpm_value() {
        let err = serde_json::from_str::<PackageJson>(r#"{"lpm": {"catalogMode": "loose"}}"#)
            .unwrap_err();
        assert!(
            err.to_string().contains("unknown variant"),
            "unknown catalogMode must fail manifest parsing, got: {err}"
        );
    }

    #[test]
    fn cleanup_unused_catalogs_deserializes_lpm_config() {
        let pkg: PackageJson =
            serde_json::from_str(r#"{"lpm": {"cleanupUnusedCatalogs": true}}"#).unwrap();
        assert_eq!(
            pkg.lpm.unwrap().cleanup_unused_catalogs,
            Some(true),
            "lpm.cleanupUnusedCatalogs should parse as an optional boolean"
        );
    }

    #[test]
    fn parse_returns_empty_for_no_peer_deps() {
        let json =
            br#"{"name":"react","version":"18.3.0","dependencies":{"loose-envify":"^1.1.0"}}"#;
        let (deps, meta) = parse_peer_dependencies(json).unwrap();
        assert!(deps.is_empty(), "expected no peerDependencies");
        assert!(meta.is_empty(), "expected no peerDependenciesMeta");
    }

    #[test]
    fn parse_extracts_peer_deps_and_meta() {
        let json = br#"{
            "name": "react-dom",
            "version": "18.3.0",
            "peerDependencies": {
                "react": "^18.3.0"
            },
            "peerDependenciesMeta": {
                "react": { "optional": false }
            }
        }"#;
        let (deps, meta) = parse_peer_dependencies(json).unwrap();
        assert_eq!(deps.get("react").map(|s| s.as_str()), Some("^18.3.0"));
        assert!(!meta.get("react").unwrap().optional);
    }

    #[test]
    fn parse_peer_dependencies_accepts_utf8_bom_prefixed_json() {
        let json = b"\xEF\xBB\xBF{\"peerDependencies\":{\"react\":\"^19.0.0\"}}";

        let (deps, meta) = parse_peer_dependencies(json).unwrap();

        assert_eq!(deps.get("react").map(String::as_str), Some("^19.0.0"));
        assert!(meta.is_empty());
    }

    #[test]
    fn parse_skips_non_string_peer_dependency_values() {
        let json = br#"{
            "name": "loose-peer-fixture",
            "peerDependencies": {
                "react": "^19.0.0",
                "skip-bool": false,
                "skip-object": {"range": "^1.0.0"}
            },
            "peerDependenciesMeta": {
                "react": { "optional": true }
            }
        }"#;
        let (deps, meta) = parse_peer_dependencies(json).unwrap();
        assert_eq!(deps.len(), 1);
        assert_eq!(deps.get("react").map(|s| s.as_str()), Some("^19.0.0"));
        assert!(meta.get("react").unwrap().optional);
    }

    #[test]
    fn unshadowed_peers_leave_out_peers_the_package_also_depends_on() {
        let json = br#"{
            "name": "sdk-like",
            "dependencies": { "zod": "^3.25 || ^4.0", "skip-bool": false },
            "optionalDependencies": { "fsevents": "^2.3.0" },
            "peerDependencies": {
                "zod": "^3.25 || ^4.0",
                "fsevents": "^2.3.0",
                "skip-bool": "^1.0.0",
                "react": "^19.0.0"
            },
            "peerDependenciesMeta": {
                "zod": { "optional": true },
                "react": { "optional": true }
            }
        }"#;
        let (deps, meta) = parse_unshadowed_peer_dependencies(json).unwrap();
        let mut names: Vec<&str> = deps.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["react", "skip-bool"]);
        assert!(!meta.contains_key("zod"));
        assert!(meta.get("react").unwrap().optional);
    }

    #[test]
    fn parse_marks_optional_peer() {
        let json = br#"{
            "name": "some-plugin",
            "peerDependencies": {
                "webpack": "^5.0.0"
            },
            "peerDependenciesMeta": {
                "webpack": { "optional": true }
            }
        }"#;
        let (deps, meta) = parse_peer_dependencies(json).unwrap();
        assert_eq!(deps.get("webpack").map(|s| s.as_str()), Some("^5.0.0"));
        assert!(meta.get("webpack").unwrap().optional);
    }

    /// Verify that the byte pre-scan needle "peerDependencies" correctly
    /// matches packages with the key present — no false negatives.
    #[test]
    fn byte_scan_needle_is_present_when_peer_deps_exist() {
        let json = br#"{"peerDependencies":{"react":"^18.0.0"}}"#;
        const NEEDLE: &[u8] = b"peerDependencies";
        assert!(json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    /// Verify the byte pre-scan correctly shows absence when there are no
    /// peer deps — no false negatives mean no unnecessary parses.
    #[test]
    fn byte_scan_needle_is_absent_when_no_peer_deps() {
        let json = br#"{"name":"lodash","version":"4.17.21","dependencies":{}}"#;
        const NEEDLE: &[u8] = b"peerDependencies";
        assert!(!json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    /// peerDependenciesMeta alone (without peerDependencies) still
    /// triggers the scan — we don't miss any peer context.
    #[test]
    fn byte_scan_matches_peer_deps_meta_alone() {
        let json = br#"{"peerDependenciesMeta":{"react":{"optional":true}}}"#;
        const NEEDLE: &[u8] = b"peerDependencies";
        assert!(json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    // ── parse_bin_field ───────────────────────────────────────────────────

    #[test]
    fn parse_bin_field_returns_none_for_no_bin() {
        let json = br#"{"name":"lodash","version":"4.17.21","dependencies":{"some":"1.0.0"}}"#;
        let result = parse_bin_field(json).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn parse_bin_field_returns_single_bin() {
        let json = br#"{"name":"my-cli","version":"1.0.0","bin":"./cli.js","dependencies":{"dep":"1.0.0"}}"#;
        let result = parse_bin_field(json).unwrap().unwrap();
        match result {
            BinConfig::Single(path) => assert_eq!(path, "./cli.js"),
            other => panic!("expected Single, got {other:?}"),
        }
    }

    #[test]
    fn parse_bin_field_returns_map_bin() {
        let json = br#"{"name":"eslint","bin":{"eslint":"./bin/eslint.js"}}"#;
        let result = parse_bin_field(json).unwrap().unwrap();
        match result {
            BinConfig::Map(map) => {
                assert_eq!(
                    map.get("eslint").map(|s| s.as_str()),
                    Some("./bin/eslint.js")
                )
            }
            other => panic!("expected Map, got {other:?}"),
        }
    }

    #[test]
    fn parse_bin_field_accepts_utf8_bom_prefixed_json() {
        let json = b"\xEF\xBB\xBF{\"name\":\"eslint\",\"bin\":{\"eslint\":\"./bin/eslint.js\"}}";

        let result = parse_bin_field(json).unwrap().unwrap();

        match result {
            BinConfig::Map(map) => {
                assert_eq!(
                    map.get("eslint").map(String::as_str),
                    Some("./bin/eslint.js")
                );
            }
            other => panic!("expected Map, got {other:?}"),
        }
    }

    /// The `"bin"` byte-scan needle correctly identifies packages with a
    /// bin field — no false negatives.
    #[test]
    fn bin_byte_scan_matches_when_bin_present() {
        let json = br#"{"name":"eslint","bin":{"eslint":"./bin/eslint.js"},"dependencies":{}}"#;
        const NEEDLE: &[u8] = b"\"bin\"";
        assert!(json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    /// The `"bin"` byte-scan needle correctly shows absence when there is
    /// no bin field — no unnecessary parse passes.
    #[test]
    fn bin_byte_scan_absent_when_no_bin() {
        let json =
            br#"{"name":"lodash","version":"4.17.21","dependencies":{},"scripts":{"test":"jest"}}"#;
        const NEEDLE: &[u8] = b"\"bin\"";
        assert!(!json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    /// Packages without bin but whose other fields contain the word "bin"
    /// in values (e.g., script paths) do NOT trigger a false-positive
    /// match on the quoted-key needle `"\"bin\""`.
    #[test]
    fn bin_byte_scan_no_false_positive_from_bin_in_value() {
        // The scripts values contain the word "bin" but the JSON key
        // `"bin"` (with quotes) is absent.
        let json =
            br#"{"name":"tool","scripts":{"start":"node dist/bin/index.js"},"dependencies":{}}"#;
        const NEEDLE: &[u8] = b"\"bin\"";
        assert!(!json.windows(NEEDLE.len()).any(|w| w == NEEDLE));
    }

    /// parse_bin_field must return the same result as read_package_json
    /// for the bin field — the minimal struct and the full struct produce
    /// identical outputs.
    #[test]
    fn parse_bin_field_parity_with_read_package_json() {
        let json = br#"{"name":"next","version":"14.0.0","bin":{"next":"./dist/bin/next"},"dependencies":{"react":"^18.0.0"}}"#;
        let tmp = std::env::temp_dir().join(format!(
            "lpm-bin-parity-{}-{:?}.json",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&tmp, json).unwrap();

        let from_full = read_package_json(&tmp).unwrap().bin;
        let from_minimal = parse_bin_field(json).unwrap();

        match (from_full, from_minimal) {
            (Some(BinConfig::Map(a)), Some(BinConfig::Map(b))) => assert_eq!(a, b),
            (None, None) => {}
            (a, b) => panic!("mismatch: full={a:?}, minimal={b:?}"),
        }
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn manifest_bytes_may_contain_bin_handles_literal_escaped_and_absent_keys() {
        assert!(manifest_bytes_may_contain_bin(
            br#"{"name":"cli","bin":"./cli.js"}"#
        ));
        assert!(manifest_bytes_may_contain_bin(
            br#"{"name":"cli","b\u0069n":"./cli.js"}"#
        ));
        assert!(manifest_bytes_may_contain_bin(
            br#"{"name":"cli","\u0062in":{"tool":"./cli.js"}}"#
        ));
        assert!(!manifest_bytes_may_contain_bin(
            br#"{"name":"tool","scripts":{"start":"node dist/bin/index.js"},"dependencies":{}}"#
        ));
        assert!(!manifest_bytes_may_contain_bin(b""));
        assert!(!manifest_bytes_may_contain_bin(b"{}"));
    }

    #[test]
    fn bin_config_entries_strips_valid_scope_prefix_and_keeps_malformed_names_for_rejection() {
        let mut map = HashMap::new();
        map.insert("@scope/tool".to_string(), "./cli.js".to_string());
        map.insert("../evil".to_string(), "./evil.js".to_string());
        map.insert("a/b".to_string(), "./ab.js".to_string());
        map.insert("@a/b/c".to_string(), "./abc.js".to_string());
        let entries: HashMap<String, String> = BinConfig::Map(map)
            .entries("@scope/pkg")
            .into_iter()
            .collect();
        assert_eq!(entries.get("tool").map(String::as_str), Some("./cli.js"));
        assert!(!entries.contains_key("@scope/tool"));
        assert!(entries.contains_key("../evil"));
        assert!(entries.contains_key("a/b"));
        assert!(entries.contains_key("@a/b/c"));
    }

    #[test]
    fn directories_bin_entries_discovers_regular_files_and_skips_symlinks_and_dotfiles() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join("my-tool"), "#!/usr/bin/env node\n").unwrap();
        std::fs::write(bin_dir.join(".hidden"), "skip").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(bin_dir.join("my-tool"), bin_dir.join("linked-tool")).unwrap();

        let content = br#"{"name":"dir-bin","directories":{"bin":"./bin"}}"#;
        assert!(manifest_bytes_may_contain_bin(content));
        let (name, entries) = parse_bin_entries_for_dir(dir.path(), content, "fallback").unwrap();
        assert_eq!(name.as_deref(), Some("dir-bin"));
        assert_eq!(
            entries,
            vec![("my-tool".to_string(), "bin/my-tool".to_string())]
        );
    }

    #[test]
    fn parse_name_and_bin_field_handles_escapes_duplicates_lossy_values_and_non_objects() {
        let escaped =
            br#"{"na\u006de":"esc","b\u0069n":{"cmd":"./cli.js","skip":123,"drop":null}}"#;
        let (name, bin) = parse_name_and_bin_field(escaped).unwrap();
        assert_eq!(name.as_deref(), Some("esc"));
        match bin.unwrap() {
            BinConfig::Map(map) => {
                assert_eq!(map.len(), 1);
                assert_eq!(map.get("cmd").map(String::as_str), Some("./cli.js"));
            }
            other => panic!("expected Map, got {other:?}"),
        }

        let duplicate_last_wins = br#"{
            "name": "first",
            "name": "second",
            "bin": "./first.js",
            "bin": {"a": "./a.js", "b": "./b.js", "b": null},
            "files": ["bin"],
            "nested": {"bin": "./ignored.js", "deep": [1, true, null, {"k": "v"}]}
        }"#;
        let (name, bin) = parse_name_and_bin_field(duplicate_last_wins).unwrap();
        assert_eq!(name.as_deref(), Some("second"));
        match bin.unwrap() {
            BinConfig::Map(map) => {
                assert_eq!(map.len(), 1);
                assert_eq!(map.get("a").map(String::as_str), Some("./a.js"));
                assert!(!map.contains_key("b"));
            }
            other => panic!("expected Map, got {other:?}"),
        }

        let non_string_override = br#"{"name":"first","name":42,"bin":"./a.js","bin":false}"#;
        let (name, bin) = parse_name_and_bin_field(non_string_override).unwrap();
        assert_eq!(name, None);
        assert!(bin.is_none());

        let files_only_bin = br#"{"name":"pkg","files":["bin"]}"#;
        let (name, bin) = parse_name_and_bin_field(files_only_bin).unwrap();
        assert_eq!(name.as_deref(), Some("pkg"));
        assert!(bin.is_none());

        for non_obj in [b"null".as_slice(), b"[]", b"123", b"\"bin\"", b"true"] {
            let (name, bin) = parse_name_and_bin_field(non_obj).unwrap();
            assert_eq!(name, None);
            assert!(bin.is_none());
        }
    }

    #[test]
    fn parse_name_and_bin_field_rejects_invalid_utf8_in_ignored_and_nested_fields() {
        let invalid_unrelated =
            b"{\"name\":\"pkg\",\"description\":\"bad\xffbyte\",\"bin\":\"./cli.js\"}";
        assert!(
            serde_json::from_slice::<serde_json::Value>(invalid_unrelated).is_err(),
            "baseline DOM parser rejects invalid UTF-8 in unrelated fields"
        );
        assert!(
            parse_name_and_bin_field(invalid_unrelated).is_err(),
            "streaming parser must reject invalid UTF-8 in ignored unrelated fields"
        );

        let invalid_nested_bin =
            b"{\"name\":\"pkg\",\"bin\":{\"ok\":\"./cli.js\",\"nested\":{\"bad\":\"\xff\"}}}";
        assert!(
            serde_json::from_slice::<serde_json::Value>(invalid_nested_bin).is_err(),
            "baseline DOM parser rejects invalid UTF-8 nested inside non-string bin entries"
        );
        assert!(
            parse_name_and_bin_field(invalid_nested_bin).is_err(),
            "streaming parser must reject invalid UTF-8 nested inside non-string bin entries"
        );
    }

    #[test]
    fn lpm_queries_parses_shorthand_and_detailed_rules_without_breaking_manifest_reads() {
        let valid = serde_json::json!({
            "name": "app",
            "lpm": {
                "queries": {
                    "no-eval": ":prod:eval",
                    "bounded-scripts": {
                        "selector": ":scripts:not(:trusted)",
                        "expect": "<=2",
                        "message": "Keep untrusted lifecycle scripts bounded",
                        "fromLockfile": false
                    },
                    "lockfile-only": {
                        "selector": ":prod:deprecated",
                        "fromLockfile": true
                    }
                }
            }
        });
        let pkg = package_json_from_value(&valid).unwrap();
        let queries = parse_named_queries_object(pkg.lpm.as_ref().and_then(|l| l.queries.as_ref()))
            .unwrap()
            .unwrap();
        assert_eq!(queries.len(), 3);

        let no_eval = parse_named_query_config("no-eval", &queries["no-eval"]).unwrap();
        assert_eq!(no_eval.selector(), ":prod:eval");
        assert_eq!(no_eval.expect(), "0");
        assert_eq!(no_eval.message(), None);
        assert!(!no_eval.from_lockfile());

        let bounded =
            parse_named_query_config("bounded-scripts", &queries["bounded-scripts"]).unwrap();
        assert_eq!(bounded.selector(), ":scripts:not(:trusted)");
        assert_eq!(bounded.expect(), "<=2");
        assert_eq!(
            bounded.message(),
            Some("Keep untrusted lifecycle scripts bounded")
        );
        assert!(!bounded.from_lockfile());

        let lockfile_only =
            parse_named_query_config("lockfile-only", &queries["lockfile-only"]).unwrap();
        assert_eq!(lockfile_only.expect(), "0");
        assert!(lockfile_only.from_lockfile());

        let unknown_field = serde_json::json!({
            "name": "app",
            "lpm": {
                "queries": {
                    "bad": {
                        "selector": ":eval",
                        "expected": "0"
                    }
                }
            }
        });
        let parsed_manifest = package_json_from_value(&unknown_field)
            .expect("unknown fields in lpm.queries must not break package.json parsing");
        let raw_bad = &parse_named_queries_object(
            parsed_manifest
                .lpm
                .as_ref()
                .and_then(|l| l.queries.as_ref()),
        )
        .unwrap()
        .unwrap()["bad"];
        let err = parse_named_query_config("bad", raw_bad)
            .expect_err("strict query config parsing must reject typo field `expected`");
        assert!(
            err.contains("bad") && err.contains("expected"),
            "error should name check and typo field: {err}"
        );

        for non_object in [
            serde_json::json!({ "name": "app", "lpm": { "queries": null } }),
            serde_json::json!({ "name": "app", "lpm": { "queries": [] } }),
            serde_json::json!({ "name": "app", "lpm": { "queries": ":eval" } }),
        ] {
            let parsed = package_json_from_value(&non_object)
                .expect("non-object lpm.queries container must not break unrelated manifest reads");
            let raw = parsed.lpm.as_ref().and_then(|l| l.queries.as_ref());
            assert!(
                parse_named_queries_object(raw).is_err(),
                "non-object lpm.queries container must fail closed during query evaluation: {non_object}"
            );
        }
    }

    #[test]
    fn dev_engines_parses_single_object_array_defaults_and_captures_invalid_entries() {
        let single = serde_json::json!({
            "name": "app",
            "packageManager": "lpm@0.90.0",
            "devEngines": {
                "runtime": { "name": "node", "version": ">=22.0.0" },
                "packageManager": { "name": "lpm", "version": "^0.90.0", "onFail": "warn" }
            }
        });
        let parsed = package_json_from_value(&single).unwrap();
        assert_eq!(parsed.package_manager.as_deref(), Some("lpm@0.90.0"));
        let dev = parsed.dev_engines.as_ref().unwrap();
        assert!(dev.invalid_fields.is_empty());
        assert_eq!(dev.runtime.len(), 1);
        assert_eq!(dev.runtime[0].name, "node");
        assert_eq!(dev.runtime[0].version.as_deref(), Some(">=22.0.0"));
        assert_eq!(dev.runtime[0].on_fail, DevEngineOnFail::Error);
        assert_eq!(dev.package_manager.len(), 1);
        assert_eq!(dev.package_manager[0].on_fail, DevEngineOnFail::Warn);

        let multi = serde_json::json!({
            "name": "app",
            "devEngines": {
                "runtime": [
                    { "name": "node", "version": "22.5.0", "onFail": "download" },
                    { "name": "bun", "version": "^1.3.0", "onFail": "ignore" },
                    { "name": "node", "onFail": "bogus" }
                ]
            }
        });
        let parsed_multi = package_json_from_value(&multi).unwrap();
        let dev_multi = parsed_multi.dev_engines.as_ref().unwrap();
        assert_eq!(dev_multi.runtime.len(), 2);
        assert_eq!(dev_multi.runtime[0].on_fail, DevEngineOnFail::Download);
        assert_eq!(dev_multi.runtime[1].on_fail, DevEngineOnFail::Ignore);
        assert_eq!(dev_multi.invalid_fields.len(), 1);
        assert!(dev_multi.invalid_fields[0].contains("bogus"));
    }

    #[cfg(unix)]
    #[test]
    fn read_package_json_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("package.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let err = read_package_json(&fifo_path).unwrap_err();
        assert!(
            err.to_string().contains("regular file"),
            "expected non-regular-file error, got: {err}"
        );
    }

    #[test]
    fn streamed_peer_dependency_parsers_match_value_dom_on_duplicate_keys_and_shadowing() {
        let raw = br#"{
            "name": "consumer",
            "peerDependencies": {
                "react": "^17.0.0",
                "react": "^18.0.0",
                "dropped": "^1.0.0",
                "dropped": 42,
                "shadowed": "^1.0.0",
                "opt-shadowed": "^2.0.0",
                "not-shadowed": "^3.0.0"
            },
            "peerDependenciesMeta": {
                "react": { "optional": "bad", "optional": true },
                "dropped": { "optional": true, "optional": "bad" },
                "shadowed": { "optional": true },
                "not-shadowed": { "extra": [1, 2, 3] }
            },
            "dependencies": {
                "shadowed": "^1.2.3",
                "not-shadowed": "^3.0.0",
                "not-shadowed": false
            },
            "optionalDependencies": {
                "opt-shadowed": "^2.1.0"
            }
        }"#;

        let (peers, meta) = parse_peer_dependencies(raw).unwrap();
        assert_eq!(peers.get("react").map(String::as_str), Some("^18.0.0"));
        assert!(!peers.contains_key("dropped"));
        assert_eq!(meta.get("react").map(|m| m.optional), Some(true));
        assert!(!meta.contains_key("dropped"));
        assert_eq!(meta.get("not-shadowed").map(|m| m.optional), Some(false));

        let (unshadowed_peers, unshadowed_meta) = parse_unshadowed_peer_dependencies(raw).unwrap();
        assert!(!unshadowed_peers.contains_key("shadowed"));
        assert!(!unshadowed_meta.contains_key("shadowed"));
        assert!(!unshadowed_peers.contains_key("opt-shadowed"));
        assert_eq!(
            unshadowed_peers.get("not-shadowed").map(String::as_str),
            Some("^3.0.0")
        );
        assert!(unshadowed_meta.contains_key("not-shadowed"));

        for non_object in [b"null".as_slice(), b"[]", b"123", b"\"str\""] {
            let (p, m) = parse_peer_dependencies(non_object).unwrap();
            assert!(p.is_empty() && m.is_empty());
            let (up, um) = parse_unshadowed_peer_dependencies(non_object).unwrap();
            assert!(up.is_empty() && um.is_empty());
        }
    }

    #[test]
    fn streamed_peer_meta_preserves_array_form_optional_entries() {
        let raw = br#"{
            "peerDependencies": { "react": "^18.0.0", "vue": "^3.0.0", "bad": "^1.0.0" },
            "peerDependenciesMeta": {
                "react": [true],
                "vue": [],
                "bad": [true, false]
            }
        }"#;
        let (_peers, meta) = parse_peer_dependencies(raw).unwrap();
        assert_eq!(meta.get("react").map(|m| m.optional), Some(true));
        assert_eq!(meta.get("vue").map(|m| m.optional), Some(false));
        assert!(!meta.contains_key("bad"));
    }

    #[test]
    fn streaming_package_json_duplicate_key_non_string_removes_earlier_entry() {
        let raw = r#"{
            "name": "dup-test",
            "scripts": { "postinstall": "node evil.js", "postinstall": null, "build": "tsc" },
            "dependencies": { "a": "1.0.0", "a": 2, "b": "2.0.0" },
            "engines": { "node": ">=18", "node": {} },
            "bin": { "cli": "./evil.js", "cli": false, "ok": "./ok.js" }
        }"#;
        let streamed: PackageJson = serde_json::from_str(raw).unwrap();
        let value: serde_json::Value = serde_json::from_str(raw).unwrap();
        let from_value = package_json_from_value(&value).unwrap();

        assert!(!streamed.scripts.contains_key("postinstall"));
        assert_eq!(
            streamed.scripts.get("build").map(String::as_str),
            Some("tsc")
        );
        assert!(!streamed.dependencies.contains_key("a"));
        assert_eq!(
            streamed.dependencies.get("b").map(String::as_str),
            Some("2.0.0")
        );
        assert!(!streamed.engines.contains_key("node"));
        let Some(BinConfig::Map(bin)) = &streamed.bin else {
            panic!("expected bin map");
        };
        assert!(!bin.contains_key("cli"));
        assert_eq!(bin.get("ok").map(String::as_str), Some("./ok.js"));

        assert_eq!(streamed.scripts, from_value.scripts);
        assert_eq!(streamed.dependencies, from_value.dependencies);
        assert_eq!(streamed.engines, from_value.engines);
        let Some(BinConfig::Map(from_value_bin)) = &from_value.bin else {
            panic!("expected bin map");
        };
        assert_eq!(bin, from_value_bin);
    }

    #[test]
    fn streaming_package_json_rejects_non_object_without_stuttering_message() {
        let err = serde_json::from_str::<PackageJson>("[]")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("expected a package.json object"),
            "unexpected error wording: {err}"
        );
    }

    #[test]
    fn streaming_package_json_validates_ignored_fields_like_serde_json_value() {
        assert!(serde_json::from_str::<PackageJson>(r#"{"name":"x","bad":1e999}"#).is_err());
        assert!(
            serde_json::from_str::<PackageJson>(r#"{"name":"x","description":"\ud800"}"#).is_err()
        );
        let deep = format!(
            "{{\"name\":\"x\",\"nested\":{}{}}}",
            "[".repeat(200),
            "]".repeat(200)
        );
        assert!(serde_json::from_str::<PackageJson>(&deep).is_err());
    }

    #[test]
    fn validate_dependency_specs_accepts_null_and_empty_array_while_rejecting_other_invalid_types()
    {
        let bad: PackageJson =
            serde_json::from_str(r#"{"name":"x","dependencies":{"ms":123,"ok":"^1.0.0"}}"#)
                .unwrap();
        let err = bad
            .validate_dependency_specs_at(Some(Path::new("packages/app/package.json")))
            .unwrap_err();
        assert!(err.contains("packages/app/package.json"), "{err}");
        assert!(err.contains("dependencies.ms"), "{err}");

        for section in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            let raw = format!(r#"{{"name":"x","{section}":null}}"#);
            let null_sec: PackageJson = serde_json::from_str(&raw).unwrap();
            assert!(
                null_sec.validate_dependency_specs().is_ok(),
                "{section}: null must be accepted as an empty dependency map"
            );
        }

        for invalid in [
            r#"{"name":"x","dependencies":123}"#,
            r#"{"name":"x","dependencies":"^1.0.0"}"#,
            r#"{"name":"x","dependencies":true}"#,
            r#"{"name":"x","dependencies":["ms"]}"#,
        ] {
            let pkg: PackageJson = serde_json::from_str(invalid).unwrap();
            assert!(
                pkg.validate_dependency_specs().is_err(),
                "invalid non-null section type must be rejected: {invalid}"
            );
        }

        let empty_arr: PackageJson =
            serde_json::from_str(r#"{"name":"x","dependencies":[]}"#).unwrap();
        assert!(
            empty_arr.validate_dependency_specs().is_ok(),
            "empty array from PHP json_encode must remain accepted"
        );

        let overwritten: PackageJson = serde_json::from_str(
            r#"{"name":"x","dependencies":{"ms":false},"dependencies":{"ms":"^2.0.0"}}"#,
        )
        .unwrap();
        assert!(
            overwritten.validate_dependency_specs().is_ok(),
            "overwritten duplicate dependency section must clear stale diagnostics"
        );
        assert_eq!(
            overwritten.dependencies.get("ms").map(String::as_str),
            Some("^2.0.0")
        );
    }

    #[test]
    fn normalize_bin_path_rejects_windows_drive_prefixes_and_bin_entries_are_deterministic() {
        assert_eq!(normalize_bin_path(r"C:\bin\cli.js"), None);
        assert_eq!(normalize_bin_path("c:/bin/cli.js"), None);
        assert_eq!(normalize_bin_path("D:cli.js"), None);
        assert_eq!(normalize_bin_path("./C:/bin/cli.js"), None);
        assert_eq!(normalize_bin_path("x/../D:cli.js"), None);
        assert_eq!(
            normalize_bin_path("/bin/cli.js").as_deref(),
            Some("bin/cli.js")
        );

        let mut map = std::collections::HashMap::new();
        map.insert("@acme/tool".to_string(), "scoped.js".to_string());
        map.insert("tool".to_string(), "exact.js".to_string());
        map.insert("@acme/alpha".to_string(), "alpha.js".to_string());
        let cfg = BinConfig::Map(map);
        let entries = cfg.entries("pkg");
        assert_eq!(
            entries,
            vec![
                ("alpha".to_string(), "alpha.js".to_string()),
                ("tool".to_string(), "exact.js".to_string()),
            ]
        );
    }

    #[test]
    fn workspace_version_falls_back_to_zero_when_missing_or_non_semver() {
        let missing = PackageJson::default();
        assert_eq!(missing.workspace_version(), "0.0.0");

        let empty = PackageJson {
            version: Some("   ".to_string()),
            ..Default::default()
        };
        assert_eq!(empty.workspace_version(), "0.0.0");

        let non_semver = PackageJson {
            version: Some("private".to_string()),
            ..Default::default()
        };
        assert_eq!(non_semver.workspace_version(), "0.0.0");

        let valid = PackageJson {
            version: Some("1.2.3-beta.1".to_string()),
            ..Default::default()
        };
        assert_eq!(valid.workspace_version(), "1.2.3-beta.1");
    }
}
