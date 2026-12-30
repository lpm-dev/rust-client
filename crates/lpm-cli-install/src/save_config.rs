//! save-policy config loader.
//!
//! Resolves the [`SaveConfig`] that flows into
//! [`crate::save_spec::decide_saved_dependency_spec`] from two TOML files:
//!
//! 1. **Project config**: `./lpm.toml` (in the install root). Highest
//!    precedence — a project that wants exact pins for everything sets
//!    `save-exact = true` here and every developer's install honors it.
//! 2. **Global config**: the configured LPM root's `config.toml`. The user's personal
//!    default for projects that don't specify one. Read via the existing
//!    [`lpm_cli_config::GlobalConfig`] reader so users can set
//!    these keys with the existing `lpm config set save-prefix '~'`
//!    command without learning a new file format.
//! 3. **Built-in defaults**: `save-prefix = "^"`, `save-exact = false`.
//!
//! Per-project values **always** win over per-user values; per-user
//! values win over the built-in default. Per-command CLI flags
//! (`--exact`/`--tilde`/`--save-prefix`) sit above this entire chain
//! and are applied in [`crate::save_spec::decide_saved_dependency_spec`]
//! itself (tier 2 in the precedence table).
//!
//! ## File format
//!
//! Both files are TOML. uses two top-level keys:
//!
//! ```toml
//! save-prefix = "^"   # one of "^", "~", or "" (empty for exact)
//! save-exact = false  # bool; true forces exact regardless of save-prefix
//! ```
//!
//! Invalid values (`save-prefix = "*"`, `save-prefix = ">="`, etc.) are
//! rejected at load time with a clear error pointing at the offending
//! file path. Unknown keys are accepted silently for forward
//! compatibility — is intentionally only adding two keys.
//!
//! ## Why not `package.json`?
//!
//! explicitly chose not to put save-policy keys under a `"lpm"`
//! block in `package.json`. Save policy is **tool behavior**, not
//! publishable package metadata. Mixing it into the manifest creates
//! avoidable churn and ambiguity (the manifest gets a diff every time
//! you tweak a personal preference). Keeping it in a sibling
//! `lpm.toml` lets the file be project-shared OR `.gitignore`'d
//! depending on the team's preference.

use crate::save_spec::{SaveConfig, SavePrefix};
use lpm_common::{LpmError, LpmRoot};
use std::path::{Path, PathBuf};

/// Origin tier that produced an effective save-policy setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveConfigSource {
    ProjectToml,
    WorkspaceToml,
    GlobalConfig,
    Default,
}

/// A save-policy key set in a workspace member's `lpm.toml` that was ignored
/// because workspace save policy is owned by the workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredMemberSaveKey {
    pub key: &'static str,
    pub member_path: PathBuf,
    pub workspace_root: PathBuf,
}

/// Effective save-policy settings together with source attribution and any
/// ignored workspace-member keys.
#[derive(Debug, Clone)]
pub struct ResolvedSaveConfig {
    pub config: SaveConfig,
    pub save_prefix_source: SaveConfigSource,
    pub save_exact_source: SaveConfigSource,
    pub ignored_member_keys: Vec<IgnoredMemberSaveKey>,
}

/// save-policy config loader. Resolves the effective
/// [`SaveConfig`] for an install command from project + global TOML.
///
/// Construct with [`Self::load_for_project`] just before invoking the
/// install pipeline. The struct is cheap to build (two file reads, no
/// caching needed across commands — each `lpm install` gets a fresh
/// view of the on-disk config).
pub struct SaveConfigLoader;

impl SaveConfigLoader {
    /// Build the effective [`SaveConfig`] for `project_dir`.
    ///
    /// For standalone projects and workspace roots, reads `<project_dir>/lpm.toml`
    /// first, then the configured LPM root's `config.toml`, then built-in defaults.
    /// For workspace members, the owning workspace root's `lpm.toml` is authoritative
    /// and member-level `save-prefix` / `save-exact` keys are ignored with a
    /// deprecation warning so install and `config list` share identical policy rules.
    ///
    /// Returns `Err(LpmError::Config)` if an active config file exists but is
    /// malformed (e.g. invalid TOML, `save-prefix = "*"`, unknown
    /// `save-prefix` value). Missing files are NOT errors — they fall
    /// through to the next tier.
    pub fn load_for_project(project_dir: &Path) -> Result<SaveConfig, LpmError> {
        let project_path = project_dir.join("lpm.toml");
        let project = read_save_keys_from_project_file(&project_path)?;
        let workspace_ctx =
            match crate::workspace_discovery_cache::find_project_workspace(project_dir) {
                Ok(Some(ws))
                    if ws.declared && !lpm_workspace::is_same_directory(&ws.root, project_dir) =>
                {
                    if project.save_prefix.is_some() || project.save_exact.is_some() {
                        lpm_cli_config::project_config::warn_deprecated_member_lpm_toml(
                            &project_path,
                            &ws.root,
                        );
                    }
                    let workspace_keys =
                        read_save_keys_from_project_file(&ws.root.join("lpm.toml"))?;
                    Some((ws.root, workspace_keys))
                }
                _ => None,
            };

        let global = match global_config_path() {
            Some(ref p) => read_save_keys_from_global_file(p)?,
            None => RawSaveKeys::default(),
        };

        let resolved = resolve_save_config_keys(
            project,
            &project_path,
            workspace_ctx.as_ref().map(|(root, _)| root.as_path()),
            workspace_ctx.as_ref().map(|(_, keys)| keys),
            global,
        );
        Ok(resolved.config)
    }

    /// Resolve effective save-policy settings and source attribution from
    /// pre-loaded TOML tables (used by `lpm config list` so it matches
    /// install precedence exactly).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_from_tables(
        project_table: &toml::map::Map<String, toml::Value>,
        project_path: &Path,
        workspace_table: &toml::map::Map<String, toml::Value>,
        workspace_path: &Path,
        workspace_root_for_member: Option<&Path>,
        global_table: &toml::map::Map<String, toml::Value>,
        global_path: &Path,
    ) -> Result<ResolvedSaveConfig, LpmError> {
        let project = read_save_keys_from_table(project_table, project_path)?;
        let workspace = if workspace_root_for_member.is_some() {
            Some(read_save_keys_from_table(workspace_table, workspace_path)?)
        } else {
            None
        };
        let global = read_save_keys_from_table(global_table, global_path)?;
        Ok(resolve_save_config_keys(
            project,
            project_path,
            workspace_root_for_member,
            workspace.as_ref(),
            global,
        ))
    }
}

fn global_config_path() -> Option<std::path::PathBuf> {
    LpmRoot::from_env()
        .ok()
        .map(|root| root.root().join("config.toml"))
}

/// Raw key snapshot from a single TOML file. `None` means the key is
/// absent (fall through to the next tier); `Some` means the file
/// explicitly set it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RawSaveKeys {
    save_prefix: Option<SavePrefix>,
    save_exact: Option<bool>,
}

fn read_save_keys_from_project_file(path: &Path) -> Result<RawSaveKeys, LpmError> {
    let Some(table) = lpm_cli_config::project_config::load_project_toml_table(path)? else {
        return Ok(RawSaveKeys::default());
    };
    read_save_keys_from_table(&table, path)
}

fn read_save_keys_from_global_file(path: &Path) -> Result<RawSaveKeys, LpmError> {
    let raw = match lpm_common::read_text_file_capped(path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    {
        Ok(raw) => raw,
        Err(lpm_common::BoundedReadError::NotFound { .. }) => {
            return Ok(RawSaveKeys::default());
        }
        Err(error) => return Err(LpmError::Config(error.to_string())),
    };

    let parsed: toml::Value = toml::from_str(&raw)
        .map_err(|e| LpmError::Config(format!("failed to parse {}: {e}", path.display())))?;

    let table = match parsed {
        toml::Value::Table(t) => t,
        _ => {
            return Err(LpmError::Config(format!(
                "{} must be a TOML table at the top level",
                path.display()
            )));
        }
    };

    read_save_keys_from_table(&table, path)
}

fn read_save_keys_from_table(
    table: &toml::map::Map<String, toml::Value>,
    path: &Path,
) -> Result<RawSaveKeys, LpmError> {
    let mut keys = RawSaveKeys::default();

    if let Some(value) = table.get("save-prefix") {
        let s = value.as_str().ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `save-prefix` must be a string (\"^\", \"~\", or \"\"), got {value}",
                path.display()
            ))
        })?;
        keys.save_prefix = Some(
            SavePrefix::parse_value(s)
                .map_err(|e| LpmError::Config(format!("{}: {e}", path.display())))?,
        );
    }

    if let Some(value) = table.get("save-exact") {
        keys.save_exact = Some(coerce_bool(value).ok_or_else(|| {
            LpmError::Config(format!(
                "{}: `save-exact` must be a boolean (`true`, `false`) or one of \
                 the string aliases (\"true\", \"false\", \"1\", \"0\", \"yes\", \
                 \"no\"), got {value}",
                path.display()
            ))
        })?);
    }

    Ok(keys)
}

/// Coerce a TOML value into a `bool` using the same string-alias rules
/// that [`lpm_cli_config::GlobalConfig::get_bool`] uses.
///
/// The generic `lpm config set <key> <value>` command (in
/// `commands/config.rs`) writes every value as
/// `toml::Value::String`, regardless of the key's intended type. So
/// `lpm config set save-exact true` literally produces
/// `save-exact = "true"` on disk. The loader MUST accept that
/// form, otherwise the documented persistent-config path is unusable.
///
/// We deliberately match `GlobalConfig::get_bool`'s string set —
/// `"true" | "1" | "yes"` for true, `"false" | "0" | "no"` for false —
/// so the loader and the rest of the LPM config readers all coerce
/// the same way. Native `Boolean(b)` is also accepted for users who
/// hand-edit `lpm.toml` directly. Anything else returns `None` and the
/// caller surfaces a clear, file-pathed error.
pub fn coerce_bool(value: &toml::Value) -> Option<bool> {
    match value {
        toml::Value::Boolean(b) => Some(*b),
        toml::Value::String(s) => match s.as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Merge per-project and per-global key snapshots into a final
/// `SaveConfig`. Per-project always wins over global; either may
/// contribute partially.
#[cfg(test)]
fn merge(project: RawSaveKeys, global: RawSaveKeys) -> SaveConfig {
    resolve_save_config_keys(project, Path::new("lpm.toml"), None, None, global).config
}

fn resolve_save_config_keys(
    project: RawSaveKeys,
    project_path: &Path,
    workspace_root_for_member: Option<&Path>,
    workspace: Option<&RawSaveKeys>,
    global: RawSaveKeys,
) -> ResolvedSaveConfig {
    let mut ignored_member_keys = Vec::new();
    if let Some(workspace_root) = workspace_root_for_member {
        if project.save_prefix.is_some() {
            ignored_member_keys.push(IgnoredMemberSaveKey {
                key: "save-prefix",
                member_path: project_path.to_path_buf(),
                workspace_root: workspace_root.to_path_buf(),
            });
        }
        if project.save_exact.is_some() {
            ignored_member_keys.push(IgnoredMemberSaveKey {
                key: "save-exact",
                member_path: project_path.to_path_buf(),
                workspace_root: workspace_root.to_path_buf(),
            });
        }
        let ws = workspace.copied().unwrap_or_default();
        let (save_prefix, save_prefix_source) = if let Some(prefix) = ws.save_prefix {
            (Some(prefix), SaveConfigSource::WorkspaceToml)
        } else if let Some(prefix) = global.save_prefix {
            (Some(prefix), SaveConfigSource::GlobalConfig)
        } else {
            (None, SaveConfigSource::Default)
        };
        let (save_exact, save_exact_source) = if let Some(exact) = ws.save_exact {
            (exact, SaveConfigSource::WorkspaceToml)
        } else if let Some(exact) = global.save_exact {
            (exact, SaveConfigSource::GlobalConfig)
        } else {
            (false, SaveConfigSource::Default)
        };
        return ResolvedSaveConfig {
            config: SaveConfig {
                save_prefix,
                save_exact,
            },
            save_prefix_source,
            save_exact_source,
            ignored_member_keys,
        };
    }

    let (save_prefix, save_prefix_source) = if let Some(prefix) = project.save_prefix {
        (Some(prefix), SaveConfigSource::ProjectToml)
    } else if let Some(prefix) = global.save_prefix {
        (Some(prefix), SaveConfigSource::GlobalConfig)
    } else {
        (None, SaveConfigSource::Default)
    };
    let (save_exact, save_exact_source) = if let Some(exact) = project.save_exact {
        (exact, SaveConfigSource::ProjectToml)
    } else if let Some(exact) = global.save_exact {
        (exact, SaveConfigSource::GlobalConfig)
    } else {
        (false, SaveConfigSource::Default)
    };
    ResolvedSaveConfig {
        config: SaveConfig {
            save_prefix,
            save_exact,
        },
        save_prefix_source,
        save_exact_source,
        ignored_member_keys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_config(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    // ── read_save_keys_from_file ─────────────────────────────────

    fn read_save_keys_from_file(path: &Path) -> Result<RawSaveKeys, LpmError> {
        read_save_keys_from_project_file(path)
    }

    #[test]
    fn missing_file_returns_empty_keys() {
        let dir = tempfile::tempdir().unwrap();
        let result = read_save_keys_from_file(&dir.path().join("lpm.toml")).unwrap();
        assert_eq!(result, RawSaveKeys::default());
    }

    #[test]
    fn empty_file_returns_empty_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "");
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result, RawSaveKeys::default());
    }

    #[test]
    fn save_prefix_caret_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-prefix = "^""#);
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_prefix, Some(SavePrefix::Caret));
        assert_eq!(result.save_exact, None);
    }

    #[test]
    fn save_prefix_tilde_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-prefix = "~""#);
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_prefix, Some(SavePrefix::Tilde));
    }

    #[test]
    fn save_prefix_empty_string_parsed_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-prefix = """#);
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_prefix, Some(SavePrefix::Empty));
    }

    #[test]
    fn save_prefix_wildcard_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-prefix = "*""#);
        let err = read_save_keys_from_file(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("lpm.toml"), "error must name the file: {msg}");
        assert!(
            msg.contains("not allowed") || msg.contains("'*'"),
            "error must explain why `*` is rejected: {msg}"
        );
        assert_eq!(msg.matches("config error:").count(), 1, "{msg}");
    }

    #[test]
    fn save_prefix_garbage_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-prefix = "garbage""#);
        assert!(read_save_keys_from_file(&path).is_err());
    }

    #[test]
    fn save_prefix_must_be_string_not_int() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "save-prefix = 42");
        let err = read_save_keys_from_file(&path).unwrap_err();
        assert!(err.to_string().contains("must be a string"));
    }

    #[test]
    fn save_exact_true_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "save-exact = true");
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_exact, Some(true));
        assert_eq!(result.save_prefix, None);
    }

    #[test]
    fn save_exact_false_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "save-exact = false");
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_exact, Some(false));
    }

    /// `lpm config set save-exact true` writes `save-exact = "true"`
    /// (a TOML string, not a boolean) because
    /// the generic `lpm config set` command serializes every value as a
    /// string. The loader MUST accept this form so the documented
    /// persistent-config path actually works.
    #[test]
    fn save_exact_string_true_accepted_for_lpm_config_set_compat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        // The exact form `lpm config set save-exact true` would write.
        write_config(&path, r#"save-exact = "true""#);
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(
            result.save_exact,
            Some(true),
            "string-form `save-exact = \"true\"` must parse as bool true \
             so `lpm config set save-exact true` is honored"
        );
    }

    #[test]
    fn save_exact_string_false_accepted_for_lpm_config_set_compat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-exact = "false""#);
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_exact, Some(false));
    }

    /// `GlobalConfig::get_bool` accepts `"1"|"yes"|"0"|"no"` as bool aliases.
    /// The loader matches that semantics so `lpm config set
    /// save-exact yes` and `lpm config set save-exact 0` also work.
    #[test]
    fn save_exact_string_yes_no_one_zero_accepted() {
        for (input, expected) in [("yes", true), ("1", true), ("no", false), ("0", false)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("lpm.toml");
            write_config(&path, &format!(r#"save-exact = "{input}""#));
            let result = read_save_keys_from_file(&path).unwrap();
            assert_eq!(
                result.save_exact,
                Some(expected),
                "string `save-exact = \"{input}\"` must parse as {expected}"
            );
        }
    }

    /// Garbage strings (not in the bool-alias set) are still rejected.
    /// `lpm config set save-exact maybe` would write `"maybe"`, which is
    /// not a known alias, so the loader surfaces a clear error pointing
    /// at the file.
    #[test]
    fn save_exact_string_garbage_rejected_with_filename() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, r#"save-exact = "maybe""#);
        let err = read_save_keys_from_file(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("lpm.toml"), "error must name the file: {msg}");
        assert!(
            msg.contains("save-exact"),
            "error must name the offending key: {msg}"
        );
    }

    /// Numeric values (not strings, not bools) are still rejected.
    /// `save-exact = 1` is invalid TOML for our purposes — the user must
    /// either write `true`/`false` or one of the documented string aliases.
    #[test]
    fn save_exact_integer_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "save-exact = 1");
        let err = read_save_keys_from_file(&path).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("save-exact"),
            "error must name the offending key: {msg}"
        );
    }

    #[test]
    fn both_keys_parsed_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "save-prefix = \"~\"\nsave-exact = true\n");
        let result = read_save_keys_from_file(&path).unwrap();
        assert_eq!(result.save_prefix, Some(SavePrefix::Tilde));
        assert_eq!(result.save_exact, Some(true));
    }

    #[test]
    fn global_config_accepts_other_keys_while_project_lpm_toml_rejects_unknown_keys() {
        let dir = tempfile::tempdir().unwrap();
        let global_path = dir.path().join("config.toml");
        write_config(
            &global_path,
            r#"
save-prefix = "^"
linker = "isolated"
noSkills = true
some-future-key = 42
"#,
        );
        let result = read_save_keys_from_global_file(&global_path).unwrap();
        assert_eq!(result.save_prefix, Some(SavePrefix::Caret));

        let project_path = dir.path().join("lpm.toml");
        write_config(
            &project_path,
            "save-prefix = \"^\"\nlinker = \"isolated\"\n",
        );
        let err = read_save_keys_from_project_file(&project_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown key `linker`"), "{err}");
        assert!(err.contains("package.json"), "{err}");
    }

    #[test]
    fn malformed_toml_returns_error_with_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lpm.toml");
        write_config(&path, "not valid toml === [[[");
        let err = read_save_keys_from_file(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("lpm.toml"), "error must name the file: {msg}");
    }

    // ── merge ────────────────────────────────────────────────────

    #[test]
    fn merge_empty_returns_defaults() {
        let cfg = merge(RawSaveKeys::default(), RawSaveKeys::default());
        assert_eq!(cfg.save_prefix, None);
        assert!(!cfg.save_exact);
    }

    #[test]
    fn merge_global_only_uses_global_values() {
        let global = RawSaveKeys {
            save_prefix: Some(SavePrefix::Tilde),
            save_exact: Some(true),
        };
        let cfg = merge(RawSaveKeys::default(), global);
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Tilde));
        assert!(cfg.save_exact);
    }

    #[test]
    fn merge_project_overrides_global() {
        let project = RawSaveKeys {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: Some(false),
        };
        let global = RawSaveKeys {
            save_prefix: Some(SavePrefix::Tilde),
            save_exact: Some(true),
        };
        let cfg = merge(project, global);
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Caret));
        assert!(
            !cfg.save_exact,
            "project save_exact=false must beat global save_exact=true"
        );
    }

    #[test]
    fn merge_partial_project_falls_through_to_global_for_unset_keys() {
        // Project sets save-prefix but not save-exact → save-exact comes
        // from global.
        let project = RawSaveKeys {
            save_prefix: Some(SavePrefix::Empty),
            save_exact: None,
        };
        let global = RawSaveKeys {
            save_prefix: Some(SavePrefix::Caret),
            save_exact: Some(true),
        };
        let cfg = merge(project, global);
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Empty));
        assert!(cfg.save_exact);
    }

    #[test]
    fn merge_save_exact_falls_through_when_neither_specified() {
        // Neither file sets save-exact → defaults to false.
        let project = RawSaveKeys {
            save_prefix: Some(SavePrefix::Tilde),
            save_exact: None,
        };
        let global = RawSaveKeys {
            save_prefix: None,
            save_exact: None,
        };
        let cfg = merge(project, global);
        assert!(!cfg.save_exact);
    }

    // ── load_for_project (integration with both files) ──────────

    #[test]
    fn load_for_project_no_files_returns_defaults() {
        // Use a synthetic project dir under a temp HOME so the global
        // reader doesn't pick up the developer's actual config.
        let project_dir = tempfile::tempdir().unwrap();
        let _home_lock = scoped_home_dir();
        let cfg = SaveConfigLoader::load_for_project(project_dir.path()).unwrap();
        assert_eq!(cfg.save_prefix, None);
        assert!(!cfg.save_exact);
    }

    #[test]
    fn load_for_project_only_project_file() {
        let project_dir = tempfile::tempdir().unwrap();
        write_config(&project_dir.path().join("lpm.toml"), r#"save-prefix = "~""#);
        let _home_lock = scoped_home_dir();
        let cfg = SaveConfigLoader::load_for_project(project_dir.path()).unwrap();
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Tilde));
    }

    #[test]
    fn load_for_project_only_global_file() {
        let project_dir = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_config(
            &home.path().join(".lpm").join("config.toml"),
            "save-exact = true",
        );
        let cfg = SaveConfigLoader::load_for_project(project_dir.path()).unwrap();
        assert_eq!(cfg.save_prefix, None);
        assert!(cfg.save_exact);
    }

    #[test]
    fn load_for_project_reads_global_file_from_lpm_home_when_set() {
        let project_dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let lpm_home = tempfile::tempdir().unwrap();
        let _env = crate::test_env::ScopedEnv::set([
            ("HOME", home.path().as_os_str().to_owned()),
            ("LPM_HOME", lpm_home.path().as_os_str().to_owned()),
        ]);
        write_config(&lpm_home.path().join("config.toml"), "save-exact = true");

        let cfg = SaveConfigLoader::load_for_project(project_dir.path()).unwrap();

        assert!(
            cfg.save_exact,
            "global save config must be read from LPM_HOME/config.toml when LPM_HOME is set",
        );
    }

    #[test]
    fn load_for_project_project_overrides_global() {
        let project_dir = tempfile::tempdir().unwrap();
        write_config(&project_dir.path().join("lpm.toml"), r#"save-prefix = "^""#);
        let home = scoped_home_dir();
        write_config(
            &home.path().join(".lpm").join("config.toml"),
            r#"save-prefix = "~""#,
        );
        let cfg = SaveConfigLoader::load_for_project(project_dir.path()).unwrap();
        assert_eq!(
            cfg.save_prefix,
            Some(SavePrefix::Caret),
            "project lpm.toml must override ~/.lpm/config.toml"
        );
    }

    #[test]
    fn load_for_project_surfaces_invalid_project_value() {
        let project_dir = tempfile::tempdir().unwrap();
        write_config(&project_dir.path().join("lpm.toml"), r#"save-prefix = "*""#);
        let _home_lock = scoped_home_dir();
        let err = SaveConfigLoader::load_for_project(project_dir.path()).unwrap_err();
        assert!(err.to_string().contains("lpm.toml"));
    }

    #[test]
    fn load_for_project_inherits_save_policy_from_owning_workspace_root_lpm_toml() {
        let root = tempfile::tempdir().unwrap();
        write_config(
            &root.path().join("package.json"),
            r#"{"name":"mono","private":true,"workspaces":["packages/*"]}"#,
        );
        write_config(
            &root.path().join("lpm.toml"),
            "save-prefix = \"~\"\nsave-exact = true\n",
        );
        let member = root.path().join("packages").join("app");
        write_config(
            &member.join("package.json"),
            r#"{"name":"@mono/app","version":"1.0.0"}"#,
        );
        let _home_lock = scoped_home_dir();
        let cfg = SaveConfigLoader::load_for_project(&member).unwrap();
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Tilde));
        assert!(cfg.save_exact);
    }

    #[test]
    fn workspace_root_save_policy_overrides_member_lpm_toml_and_reports_ignored_keys() {
        let root = tempfile::tempdir().unwrap();
        write_config(
            &root.path().join("package.json"),
            r#"{"name":"mono","private":true,"workspaces":["packages/*"]}"#,
        );
        write_config(&root.path().join("lpm.toml"), "save-prefix = \"~\"\n");
        let member = root.path().join("packages").join("app");
        write_config(
            &member.join("package.json"),
            r#"{"name":"@mono/app","version":"1.0.0"}"#,
        );
        write_config(
            &member.join("lpm.toml"),
            "save-prefix = \"^\"\nsave-exact = true\n",
        );
        let _home_lock = scoped_home_dir();
        let cfg = SaveConfigLoader::load_for_project(&member).unwrap();
        assert_eq!(cfg.save_prefix, Some(SavePrefix::Tilde));
        assert!(!cfg.save_exact);

        let member_table =
            toml::from_str::<toml::Table>("save-prefix = \"^\"\nsave-exact = true\n").unwrap();
        let workspace_table = toml::from_str::<toml::Table>("save-prefix = \"~\"\n").unwrap();
        let resolved = SaveConfigLoader::resolve_from_tables(
            &member_table,
            &member.join("lpm.toml"),
            &workspace_table,
            &root.path().join("lpm.toml"),
            Some(root.path()),
            &toml::Table::new(),
            Path::new("/tmp/config.toml"),
        )
        .unwrap();
        assert_eq!(resolved.config.save_prefix, Some(SavePrefix::Tilde));
        assert_eq!(resolved.save_prefix_source, SaveConfigSource::WorkspaceToml);
        assert!(!resolved.config.save_exact);
        assert_eq!(resolved.save_exact_source, SaveConfigSource::Default);
        let ignored_keys: Vec<&str> = resolved
            .ignored_member_keys
            .iter()
            .map(|entry| entry.key)
            .collect();
        assert_eq!(ignored_keys, vec!["save-prefix", "save-exact"]);
    }

    #[test]
    fn load_for_project_surfaces_invalid_global_value() {
        let project_dir = tempfile::tempdir().unwrap();
        let home = scoped_home_dir();
        write_config(
            &home.path().join(".lpm").join("config.toml"),
            r#"save-prefix = "garbage""#,
        );
        let err = SaveConfigLoader::load_for_project(project_dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("config.toml"),
            "error must name the global file: {msg}"
        );
    }

    /// Test helper: redirect HOME and LPM_HOME to a per-test temp
    /// directory so the global config reader doesn't pick up the
    /// developer's actual LPM root. Returns a `TempDir` whose lifetime
    /// brackets the override — drop it at the end of the test to restore.
    ///
    /// **Concurrency note:** uses `std::env::set_var`, which is process-
    /// global. The test runner may run these tests in parallel, so we
    /// serialize them under a mutex.
    fn scoped_home_dir() -> ScopedHomeDir {
        let dir = tempfile::tempdir().unwrap();
        let env = crate::test_env::ScopedEnv::set([
            ("HOME", dir.path().as_os_str().to_owned()),
            ("LPM_HOME", dir.path().join(".lpm").as_os_str().to_owned()),
        ]);
        ScopedHomeDir { dir, _env: env }
    }

    struct ScopedHomeDir {
        dir: tempfile::TempDir,
        _env: crate::test_env::ScopedEnv,
    }

    impl ScopedHomeDir {
        fn path(&self) -> &Path {
            self.dir.path()
        }
    }
}
