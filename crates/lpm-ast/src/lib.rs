//! OXC-based source import scanning, member-sharded import/edge caching,
//! unified phantom-dependency analysis, and 4-edge workspace boundary & impact
//! collection.

pub mod edges;
pub mod phantom;
pub mod scanner;

pub use edges::{
    MemberEdgeScan, ModuleEdge, ModuleEdgeKind, SpecifierClass, TsconfigPathMapping,
    WorkspaceEdgeTarget, classify_specifier, resolve_relative_posix_path, resolve_subpath_import,
    resolve_tsconfig_alias, scan_member_edges_checked,
};
pub use phantom::{
    ImportVerification, PhantomDepResult, PhantomImport, UnresolvedImport,
    analyze_phantom_deps_from_imports, analyze_phantom_summaries, detect_phantom_deps,
    detect_phantom_deps_from_imports, verify_imports, verify_imports_from_imports,
};
pub use scanner::{
    ProjectAliases, SourceImport, SourcePathFilter, extract_package_name, extract_package_name_str,
    scan_dependency_imports_checked, scan_source_imports, scan_source_imports_cancellable,
    scan_source_imports_checked,
};
