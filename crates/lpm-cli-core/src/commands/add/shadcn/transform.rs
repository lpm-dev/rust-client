//! Shadcn source-file transformation wrapper built on `lpm_ast::source_transform`.

use crate::commands::add::{EffectiveTailwindVersion, ProjectAddContext};
use lpm_ast::source_transform::{
    SourceTransformOptions, SourceTransformOutput, TailwindTransformVersion, transform_source_file,
};
use lpm_common::LpmError;
use std::path::{Path, PathBuf};

/// Returns `true` when `components.json` explicitly configures `"tsx": false`.
pub(super) fn is_js_only_project(project_ctx: &ProjectAddContext) -> bool {
    project_ctx.components_json.as_ref().and_then(|cj| cj.tsx) == Some(false)
}

/// Rewrites a TypeScript file extension to its JavaScript counterpart when
/// `components.json` sets `"tsx": false` (`.tsx` -> `.jsx`, `.ts` -> `.js`,
/// `.mts` -> `.mjs`, `.cts` -> `.cjs`). Non-TypeScript paths are unchanged.
pub(super) fn map_dest_path_for_tsx_setting(
    path: PathBuf,
    project_ctx: &ProjectAddContext,
) -> PathBuf {
    if !is_js_only_project(project_ctx) {
        return path;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return path;
    };
    let replacement = match ext.to_ascii_lowercase().as_str() {
        "tsx" => "jsx",
        "ts" => "js",
        "mts" => "mjs",
        "cts" => "cjs",
        _ => return path,
    };
    // Preserve `.d.ts` declaration files untouched.
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (name.ends_with(".d.ts") || name.ends_with(".d.mts") || name.ends_with(".d.cts"))
    {
        return path;
    }
    path.with_extension(replacement)
}

/// Builds `SourceTransformOptions` from the unified `ProjectAddContext`.
pub(super) fn build_transform_options(project_ctx: &ProjectAddContext) -> SourceTransformOptions {
    let cj = project_ctx.components_json.as_ref();
    let tw = cj.and_then(|c| c.tailwind.as_ref());
    let tailwind_version = match project_ctx.effective_tailwind_version {
        EffectiveTailwindVersion::V4 => Some(TailwindTransformVersion::V4),
        EffectiveTailwindVersion::V3 => Some(TailwindTransformVersion::V3),
        EffectiveTailwindVersion::Unknown => None,
    };

    SourceTransformOptions {
        icon_library: cj.and_then(|c| c.icon_library.clone()),
        rtl: cj.and_then(|c| c.rtl).unwrap_or(false),
        tailwind_prefix: tw.and_then(|t| t.prefix.clone()),
        tailwind_version,
        css_variables: tw.and_then(|t| t.css_variables),
        base_color: tw.and_then(|t| t.base_color.clone()),
        menu_color: cj.and_then(|c| c.menu_color.clone()),
        menu_accent: cj.and_then(|c| c.menu_accent.clone()),
        strip_typescript: is_js_only_project(project_ctx),
    }
}

/// Runs OXC-backed icon, Tailwind, RTL, prefix, menu, color, and optional
/// TypeScript-stripping transforms on a single delivered shadcn JS/TS file.
pub(super) fn apply_shadcn_source_transforms(
    source_path: &str,
    content: &str,
    options: &SourceTransformOptions,
) -> Result<SourceTransformOutput, LpmError> {
    transform_source_file(Path::new(source_path), content, options).map_err(|err| {
        LpmError::SourcePackage(format!("failed to transform '{source_path}': {err}"))
    })
}
