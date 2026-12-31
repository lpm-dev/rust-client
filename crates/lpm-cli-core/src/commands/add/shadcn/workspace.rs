//! Monorepo cross-member routing for shadcn aliases and stylesheets.
//!
//! Resolves `components.json` slot aliases (such as `"ui": "@workspace/ui/components"`)
//! and `tailwind.css` paths (such as `"../../packages/ui/src/styles/globals.css"`)
//! through `tsconfig.json` and discovered workspace membership. Destinations
//! inside a declared sibling workspace member are routed to that member
//! transactionally; paths escaping the workspace or targeting non-member
//! directories fail closed with an actionable diagnostic.

use crate::commands::add::slots::{ComponentsJson, DestinationSlot, ResolvedTsconfigPaths};
use lpm_common::LpmError;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// A validated destination directory owned by a sibling workspace member.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceSlotTarget {
    /// Canonical root directory of the owning workspace member (e.g. `.../packages/ui`).
    pub member_root: PathBuf,
    /// Planned absolute directory (`member_root.join(&dir_in_member)`).
    pub abs_dir: PathBuf,
    /// Original configured import alias (e.g. `"@workspace/ui/components"`).
    pub alias: String,
    /// Exact resolved path relative to `member_root` (for `Utils` file aliases
    /// like `src/lib/utils` before parent extraction).
    pub exact_rel_in_member: PathBuf,
}

/// A validated stylesheet owned by a sibling workspace member.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceCssTarget {
    pub member_root: PathBuf,
    pub rel_in_member: PathBuf,
    pub abs_path: PathBuf,
}

/// Precomputed cross-member routing destinations for a shadcn delivery.
#[derive(Debug, Clone, Default)]
pub(crate) struct WorkspaceRoutingTable {
    pub workspace_root: Option<PathBuf>,
    pub slot_targets: BTreeMap<DestinationSlot, WorkspaceSlotTarget>,
    pub slot_errors: BTreeMap<DestinationSlot, String>,
    pub css_target: Option<WorkspaceCssTarget>,
    pub css_error: Option<String>,
}

impl WorkspaceRoutingTable {
    pub fn has_cross_member_targets(&self) -> bool {
        !self.slot_targets.is_empty() || self.css_target.is_some()
    }

    pub fn slot_target(&self, slot: DestinationSlot) -> Option<&WorkspaceSlotTarget> {
        self.slot_targets.get(&slot)
    }

    pub fn check_slot(
        &self,
        slot: DestinationSlot,
    ) -> Result<Option<&WorkspaceSlotTarget>, LpmError> {
        if let Some(err) = self.slot_errors.get(&slot) {
            return Err(LpmError::SourcePackage(err.clone()));
        }
        Ok(self.slot_targets.get(&slot))
    }

    pub fn check_css(&self) -> Result<Option<&WorkspaceCssTarget>, LpmError> {
        if let Some(err) = &self.css_error {
            return Err(LpmError::SourcePackage(err.clone()));
        }
        Ok(self.css_target.as_ref())
    }

    /// Formats `abs_path` relative to the workspace root when cross-member
    /// routing is active, falling back to `project_root_canonical`.
    pub fn display_path(&self, project_root_canonical: &Path, abs_path: &Path) -> String {
        if self.has_cross_member_targets()
            && let Some(ws_root) = &self.workspace_root
            && let Ok(rel) = abs_path.strip_prefix(ws_root)
        {
            let rendered = rel.to_string_lossy().replace('\\', "/");
            if !rendered.is_empty() {
                return rendered;
            }
        }
        let stripped = abs_path
            .strip_prefix(project_root_canonical)
            .unwrap_or(abs_path);
        let rendered = stripped.to_string_lossy().replace('\\', "/");
        if rendered.is_empty() {
            ".".to_string()
        } else {
            rendered
        }
    }

    /// Resolves all cross-member aliases and CSS paths declared in
    /// `components.json`. Unsafe or out-of-workspace targets are recorded per
    /// slot / stylesheet and fail closed whenever an item actually delivers to
    /// that slot or injects CSS into that stylesheet.
    pub fn build(
        project_root_canonical: &Path,
        workspace_root: Option<&Path>,
        components_json: Option<&ComponentsJson>,
        tsconfig: Option<&ResolvedTsconfigPaths>,
    ) -> Result<Self, LpmError> {
        let Some(cj) = components_json else {
            return Ok(Self::default());
        };

        let canonical_ws_root = workspace_root.and_then(|r| r.canonicalize().ok());
        let mut discovered_members: Option<Vec<PathBuf>> = None;

        let mut slot_targets = BTreeMap::new();
        let mut slot_errors = BTreeMap::new();
        for slot in [
            DestinationSlot::Ui,
            DestinationSlot::Components,
            DestinationSlot::Hooks,
            DestinationSlot::Lib,
            DestinationSlot::Utils,
        ] {
            let Some(alias) = cj.aliases.alias_for_slot(slot) else {
                continue;
            };
            let Some(tsconfig) = tsconfig else {
                continue;
            };
            let Some(matched_raw) = match_tsconfig_raw_target(alias, tsconfig) else {
                continue;
            };
            let Some(resolved_abs) = lexical_join_abs(project_root_canonical, &matched_raw) else {
                slot_errors.insert(
                    slot,
                    format!(
                        "components.json aliases.{} ('{}') resolves to an invalid path '{}'",
                        slot.as_str(),
                        lpm_common::sanitize_terminal_inline(alias),
                        lpm_common::sanitize_terminal_inline(&matched_raw),
                    ),
                );
                continue;
            };
            if resolved_abs.starts_with(project_root_canonical) {
                continue;
            }

            // Alias resolves OUTSIDE this project — require a declared sibling
            // workspace member of the same workspace or record a fail-closed error.
            let members =
                ensure_discovered_members(&mut discovered_members, canonical_ws_root.as_deref())?;
            let Some(ws_root) = canonical_ws_root.as_deref() else {
                slot_errors.insert(
                    slot,
                    format!(
                        "components.json aliases.{} ('{}') points outside this project to '{}' and no workspace was discovered; move the target inside this package or configure a workspace",
                        slot.as_str(),
                        lpm_common::sanitize_terminal_inline(alias),
                        resolved_abs.display(),
                    ),
                );
                continue;
            };
            let Some(member_root) = find_owning_workspace_member(ws_root, members, &resolved_abs)
            else {
                slot_errors.insert(
                    slot,
                    format!(
                        "components.json aliases.{} ('{}') resolves outside this project to '{}', which is not a declared member of workspace '{}'; refusing to copy into the current app instead",
                        slot.as_str(),
                        lpm_common::sanitize_terminal_inline(alias),
                        resolved_abs.display(),
                        ws_root.display(),
                    ),
                );
                continue;
            };

            if let Err(err) = validate_no_symlink_escape(ws_root, &member_root, &resolved_abs) {
                slot_errors.insert(slot, err.to_string());
                continue;
            }
            let Ok(exact_rel) = resolved_abs
                .strip_prefix(&member_root)
                .map(Path::to_path_buf)
            else {
                slot_errors.insert(
                    slot,
                    format!(
                        "components.json aliases.{} ('{}') escaped owning workspace member '{}'",
                        slot.as_str(),
                        lpm_common::sanitize_terminal_inline(alias),
                        member_root.display(),
                    ),
                );
                continue;
            };
            if let Err(err) = validate_member_rel_safe(&exact_rel, slot.as_str(), alias) {
                slot_errors.insert(slot, err.to_string());
                continue;
            }

            let dir_in_member = if slot == DestinationSlot::Utils
                && !member_root.join(&exact_rel).is_dir()
                && let Some(parent) = exact_rel.parent().filter(|p| !p.as_os_str().is_empty())
            {
                parent.to_path_buf()
            } else {
                exact_rel.clone()
            };
            let abs_dir = member_root.join(&dir_in_member);
            slot_targets.insert(
                slot,
                WorkspaceSlotTarget {
                    member_root,
                    abs_dir,
                    alias: alias.to_string(),
                    exact_rel_in_member: exact_rel,
                },
            );
        }

        // Also resolve cross-member `tailwind.css` (e.g. `../../packages/ui/src/styles/globals.css`).
        let mut css_target = None;
        let mut css_error = None;
        if let Some(raw_css) = cj
            .tailwind
            .as_ref()
            .and_then(|tw| tw.css.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let normalized = raw_css.replace('\\', "/");
            if Path::new(&normalized)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                match lexical_join_abs(project_root_canonical, &normalized) {
                    None => {
                        css_error = Some(format!(
                            "refusing components.json tailwind.css '{}': path escapes filesystem root",
                            lpm_common::sanitize_terminal_inline(raw_css)
                        ));
                    }
                    Some(resolved_abs) if !resolved_abs.starts_with(project_root_canonical) => {
                        let members = ensure_discovered_members(
                            &mut discovered_members,
                            canonical_ws_root.as_deref(),
                        )?;
                        let Some(ws_root) = canonical_ws_root.as_deref() else {
                            css_error = Some(format!(
                                "components.json tailwind.css '{}' points outside this project and no workspace was discovered",
                                lpm_common::sanitize_terminal_inline(raw_css)
                            ));
                            return Ok(Self {
                                workspace_root: canonical_ws_root,
                                slot_targets,
                                slot_errors,
                                css_target,
                                css_error,
                            });
                        };
                        let Some(member_root) =
                            find_owning_workspace_member(ws_root, members, &resolved_abs)
                        else {
                            css_error = Some(format!(
                                "components.json tailwind.css '{}' resolves to '{}', which is not a declared member of workspace '{}'",
                                lpm_common::sanitize_terminal_inline(raw_css),
                                resolved_abs.display(),
                                ws_root.display(),
                            ));
                            return Ok(Self {
                                workspace_root: canonical_ws_root,
                                slot_targets,
                                slot_errors,
                                css_target,
                                css_error,
                            });
                        };
                        let Ok(rel_in_member) = resolved_abs
                            .strip_prefix(&member_root)
                            .map(Path::to_path_buf)
                        else {
                            css_error = Some(format!(
                                "components.json tailwind.css '{}' escaped owning workspace member",
                                lpm_common::sanitize_terminal_inline(raw_css)
                            ));
                            return Ok(Self {
                                workspace_root: canonical_ws_root,
                                slot_targets,
                                slot_errors,
                                css_target,
                                css_error,
                            });
                        };
                        let rel_str = rel_in_member.to_string_lossy().replace('\\', "/");
                        match crate::commands::add::css_inject::resolve_existing_css_target(
                            &member_root,
                            &rel_str,
                        ) {
                            Ok(Some((validated_rel, canonical_css))) => {
                                css_target = Some(WorkspaceCssTarget {
                                    member_root,
                                    rel_in_member: validated_rel,
                                    abs_path: canonical_css,
                                });
                            }
                            Ok(None) => {}
                            Err(err) => {
                                css_error = Some(err.to_string());
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
        }

        Ok(Self {
            workspace_root: canonical_ws_root,
            slot_targets,
            slot_errors,
            css_target,
            css_error,
        })
    }
}

/// Matches `alias` against `tsconfig.paths` returning the raw rebased relative
/// target string (which may begin with `../` for monorepo sibling packages).
fn ensure_discovered_members<'a>(
    cache: &'a mut Option<Vec<PathBuf>>,
    canonical_ws_root: Option<&Path>,
) -> Result<&'a [PathBuf], LpmError> {
    if cache.is_none() {
        let members = if let Some(ws_root) = canonical_ws_root {
            match lpm_workspace::discover_workspace(ws_root) {
                Ok(Some(ws)) => ws
                    .members
                    .into_iter()
                    .filter_map(|m| m.path.canonicalize().ok())
                    .collect(),
                Ok(None) => Vec::new(),
                Err(err) => {
                    return Err(LpmError::Workspace(format!(
                        "workspace discovery failed while resolving monorepo shadcn aliases: {err}"
                    )));
                }
            }
        } else {
            Vec::new()
        };
        *cache = Some(members);
    }
    Ok(cache.as_deref().unwrap_or(&[]))
}

fn match_tsconfig_raw_target(alias: &str, tsconfig: &ResolvedTsconfigPaths) -> Option<String> {
    let clean = alias.trim().trim_end_matches('/');
    if clean.is_empty() {
        return None;
    }

    let mut best_wildcard: Option<(usize, String)> = None;
    for (pattern, targets) in &tsconfig.paths {
        let Some(Some(first_target)) = targets.first() else {
            continue;
        };
        if !pattern.contains('*') {
            if pattern == clean {
                return Some(first_target.clone());
            }
            continue;
        }
        let Some((prefix, suffix)) = pattern.split_once('*') else {
            continue;
        };
        if suffix.contains('*') || (prefix.is_empty() && suffix.is_empty()) {
            continue;
        }
        let matched = if let Some(after_prefix) = clean.strip_prefix(prefix)
            && let Some(mid) = after_prefix.strip_suffix(suffix)
        {
            Some(mid)
        } else if suffix.is_empty() && prefix.strip_suffix('/') == Some(clean) {
            Some("")
        } else {
            None
        };
        if let Some(matched) = matched {
            let replaced = first_target.replacen('*', matched, 1);
            let score = prefix.len();
            if best_wildcard
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best_wildcard = Some((score, replaced));
            }
        }
    }
    best_wildcard.map(|(_, path)| path)
}

fn lexical_join_abs(base: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
        || lpm_source_config::starts_with_drive(rel)
    {
        return None;
    }
    let mut out = base.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Finds the most specific declared workspace member containing `target_abs`.
fn find_owning_workspace_member(
    ws_root: &Path,
    members: &[PathBuf],
    target_abs: &Path,
) -> Option<PathBuf> {
    if !target_abs.starts_with(ws_root) {
        return None;
    }
    members
        .iter()
        .filter(|member| target_abs.starts_with(member))
        .max_by_key(|member| member.components().count())
        .cloned()
}

fn validate_no_symlink_escape(
    ws_root: &Path,
    member_root: &Path,
    target_abs: &Path,
) -> Result<(), LpmError> {
    let rel = target_abs.strip_prefix(member_root).map_err(|_| {
        LpmError::SourcePackage(format!(
            "workspace destination '{}' is outside owning member '{}'",
            target_abs.display(),
            member_root.display()
        ))
    })?;

    // Inspect EVERY path component from `member_root` down to `target_abs` with
    // `symlink_metadata` so dangling symlinks pointing outside the member or
    // workspace are never skipped by `Path::exists()`.
    let mut cur = member_root.to_path_buf();
    let mut deepest_existing = member_root.to_path_buf();
    for component in rel.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(seg) => cur.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(LpmError::SourcePackage(format!(
                    "workspace destination '{}' contains invalid path component",
                    target_abs.display()
                )));
            }
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if lpm_common::is_symlink_or_junction(&meta) {
                    return Err(LpmError::SourcePackage(format!(
                        "workspace destination '{}' traverses symlink or junction '{}'",
                        target_abs.display(),
                        cur.display()
                    )));
                }
                deepest_existing = cur.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(LpmError::Io(err)),
        }
    }

    let canonical_existing = deepest_existing.canonicalize().map_err(LpmError::Io)?;
    if !canonical_existing.starts_with(member_root) || !canonical_existing.starts_with(ws_root) {
        return Err(LpmError::SourcePackage(format!(
            "workspace destination '{}' resolves via symlink outside owning member '{}'",
            target_abs.display(),
            member_root.display()
        )));
    }
    Ok(())
}

fn validate_member_rel_safe(rel: &Path, slot_name: &str, alias: &str) -> Result<(), LpmError> {
    if rel.as_os_str().is_empty() {
        return Err(LpmError::SourcePackage(format!(
            "components.json aliases.{slot_name} ('{}') cannot target a workspace member root directly",
            lpm_common::sanitize_terminal_inline(alias)
        )));
    }
    if rel.components().any(|c| {
        matches!(c, Component::Normal(name) if lpm_common::project_state::is_project_state_name(name)
            || name.to_str().is_some_and(lpm_common::names::is_git_dir_name))
    }) {
        return Err(LpmError::SourcePackage(format!(
            "components.json aliases.{slot_name} ('{}') targets a reserved directory",
            lpm_common::sanitize_terminal_inline(alias)
        )));
    }
    Ok(())
}
