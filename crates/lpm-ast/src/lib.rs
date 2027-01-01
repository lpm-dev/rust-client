//! OXC-based source import scanning, member-sharded import/edge caching,
//! unified phantom-dependency analysis, and 4-edge workspace boundary & impact
//! collection.

pub mod edges;
pub mod phantom;
pub mod scanner;
pub mod source_transform;

pub use edges::{
    DiscoveredSymlink, EdgeResolutionVia, EdgeScanOptions, MemberEdgeScan, ModuleEdge,
    ModuleEdgeKind, NestedSubpathImportsOverlay, ResolvedWorkspaceEdgeTarget, ScannedSourceFile,
    SkippedSourceFile, SpecifierClass, SubpathImportsMap, TsconfigPathMapping, WorkspaceEdgeTarget,
    classify_specifier, expand_wildcard_bounded, is_governance_skipped_member_subpath,
    is_governance_skipped_root_dir, is_unc_or_device_path, is_unc_path_inside_allowed_root,
    parse_subpath_imports_from_json_value, resolve_absolute_path_in_workspace,
    resolve_edge_targets, resolve_edge_targets_with_lexical_paths,
    resolve_edge_targets_with_nested_overlay, resolve_edge_targets_with_root,
    resolve_member_relative_to_workspace, resolve_relative_posix_path,
    resolve_relative_with_bounce_back, resolve_subpath_import, resolve_tsconfig_alias,
    run_in_scan_pool, safe_canonicalize_confined, safe_canonicalize_unc_checked,
    scan_member_edges_checked, scan_member_edges_with_options, scan_single_file_edges_in_dir,
    scan_single_file_edges_in_dir_with_max_bytes, strip_windows_drive_verbatim_prefix,
};
pub use phantom::{
    ImportVerification, PhantomDepResult, PhantomImport, UnresolvedImport,
    analyze_phantom_deps_from_imports, analyze_phantom_summaries, definitely_typed_package_name,
    detect_browser_polyfill_builtin_phantoms, detect_missing_transitive_types_phantoms,
    detect_phantom_deps, detect_phantom_deps_from_imports, is_non_browser_node_path,
    verify_imports, verify_imports_from_imports,
};
pub use scanner::{
    ProjectAliases, SOURCE_SCAN_MAX_FILE_BYTES, SourceImport, SourcePathFilter,
    extract_package_name, extract_package_name_str, extract_script_entrypoints, parse_jsonc,
    scan_dependency_imports_checked, scan_dependency_imports_checked_with_script_files,
    scan_source_imports, scan_source_imports_cancellable, scan_source_imports_checked,
};
