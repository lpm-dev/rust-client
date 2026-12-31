//! OXC-backed AST transformations for source-delivered JSX/TSX/JS/TS files.
//!
//! Provides syntax-aware icon placeholder replacement, Tailwind/RTL/prefix/
//! menu/color class token transforms in JSX and class-composition expressions,
//! and parser-backed TypeScript syntax stripping (for `tsx: false` projects).

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::{
    Argument, CallExpression, ExportSpecifier, Expression, IdentifierReference,
    ImportDeclarationSpecifier, JSXAttributeItem, JSXAttributeName, JSXAttributeValue, JSXElement,
    JSXElementName, ObjectExpression, ObjectPropertyKind, Program, PropertyKey, Statement,
    TemplateLiteral,
};
use oxc_ast_visit::{Visit, walk};
use oxc_codegen::{Codegen, CodegenOptions, IndentChar};
use oxc_parser::{ParseOptions, Parser};
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};
use oxc_transformer::{JsxOptions, Module, TransformOptions, Transformer, TypeScriptOptions};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::panic::AssertUnwindSafe;
use std::path::Path;

/// Maximum source file size accepted for AST transformations (4 MiB).
pub const MAX_TRANSFORM_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum AST nesting depth accepted before aborting traversal or TS stripping.
const MAX_AST_DEPTH: usize = 256;

/// Sentinel payload unwound when AST depth or stack floor limits are exceeded.
struct TransformDepthExceeded;

/// Tailwind major version mode for class-prefix transformations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailwindTransformVersion {
    V3,
    V4,
}

/// Configuration for shadcn source-file AST transformations.
#[derive(Debug, Clone, Default)]
pub struct SourceTransformOptions {
    /// Configured icon library (e.g. `"lucide"`, `"tabler"`, `"phosphor"`,
    /// `"remixicon"`, `"radix"`, `"hugeicons"`). Defaults to `"lucide"` when `None`.
    pub icon_library: Option<String>,
    /// Enable right-to-left physical-to-logical utility conversion.
    pub rtl: bool,
    /// Optional Tailwind class prefix (e.g. `"tw"` for v4 or `"tw-"` for v3).
    pub tailwind_prefix: Option<String>,
    /// Effective Tailwind version for prefix syntax (`tw:flex` vs `tw-flex`).
    pub tailwind_version: Option<TailwindTransformVersion>,
    /// Whether CSS variables are enabled (`Some(false)` converts semantic color
    /// utilities like `bg-popover` / `text-muted-foreground` to palette colors).
    pub css_variables: Option<bool>,
    /// Base color palette when `css_variables == Some(false)` (default `"neutral"`).
    pub base_color: Option<String>,
    /// Menu color setting (`"default"`, `"inverted"`, `"default-translucent"`,
    /// `"inverted-translucent"`).
    pub menu_color: Option<String>,
    /// Menu accent setting (`"subtle"` or `"bold"`).
    pub menu_accent: Option<String>,
    /// Strip TypeScript syntax to emit valid JSX/JS (`components.json > tsx: false`).
    pub strip_typescript: bool,
}

/// Result of running [`transform_source_file`].
#[derive(Debug, Clone)]
pub struct SourceTransformOutput {
    pub code: String,
    pub changed: bool,
    /// Additional npm packages required by replaced icon placeholders
    /// (e.g. `lucide-react`, `@tabler/icons-react`).
    pub added_packages: Vec<String>,
    /// Non-fatal diagnostics (e.g. unsupported icon library or dynamic icon prop).
    pub warnings: Vec<String>,
}

struct IconLibrarySpec {
    attr_name: &'static str,
    package_name: &'static str,
    /// For libraries like Hugeicons that wrap icon data in `<HugeiconsIcon icon={Data} />`.
    wrapper_component: Option<(&'static str, &'static str)>,
}

fn resolve_icon_library(name: &str) -> Option<IconLibrarySpec> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "lucide" => Some(IconLibrarySpec {
            attr_name: "lucide",
            package_name: "lucide-react",
            wrapper_component: None,
        }),
        "tabler" => Some(IconLibrarySpec {
            attr_name: "tabler",
            package_name: "@tabler/icons-react",
            wrapper_component: None,
        }),
        "phosphor" => Some(IconLibrarySpec {
            attr_name: "phosphor",
            package_name: "@phosphor-icons/react",
            wrapper_component: None,
        }),
        "remixicon" => Some(IconLibrarySpec {
            attr_name: "remixicon",
            package_name: "@remixicon/react",
            wrapper_component: None,
        }),
        "radix" => Some(IconLibrarySpec {
            attr_name: "radix",
            package_name: "@radix-ui/react-icons",
            wrapper_component: None,
        }),
        "hugeicons" => Some(IconLibrarySpec {
            attr_name: "hugeicons",
            package_name: "@hugeicons/core-free-icons",
            wrapper_component: Some(("@hugeicons/react", "HugeiconsIcon")),
        }),
        _ => None,
    }
}

const ICON_LIBRARY_ATTRS: &[&str] = &[
    "lucide",
    "tabler",
    "hugeicons",
    "phosphor",
    "remixicon",
    "radix",
];

#[derive(Debug, Clone)]
struct SpanEdit {
    start: usize,
    end: usize,
    replacement: String,
}

/// Applies OXC-backed icon placeholder replacement, Tailwind/RTL/prefix/menu/color
/// class transforms, and optional TypeScript stripping to a JS/TS/JSX/TSX file.
pub fn transform_source_file(
    source_path: &Path,
    source: &str,
    options: &SourceTransformOptions,
) -> Result<SourceTransformOutput, String> {
    if source.len() > MAX_TRANSFORM_FILE_BYTES {
        return Ok(SourceTransformOutput {
            code: source.to_string(),
            changed: false,
            added_packages: Vec::new(),
            warnings: vec![format!(
                "skipped AST transform for '{}': file exceeds {} byte cap",
                source_path.display(),
                MAX_TRANSFORM_FILE_BYTES
            )],
        });
    }

    let mut current = source.to_string();
    let mut changed = false;
    let mut added_packages = BTreeSet::new();
    let mut warnings = Vec::new();

    // Pass 1: IconPlaceholder replacement + class token transforms via span edits
    // so formatting, comments, and unrelated code remain untouched.
    let (pass1_code, pass1_changed, pass1_pkgs, pass1_warnings) =
        apply_icon_and_class_transforms(source_path, &current, options)?;
    if pass1_changed {
        current = pass1_code;
        changed = true;
    }
    added_packages.extend(pass1_pkgs);
    warnings.extend(pass1_warnings);

    // Pass 2: TypeScript syntax stripping when `tsx: false` is configured.
    if options.strip_typescript && is_typescript_path(source_path) {
        let stripped = strip_typescript_preserving_jsx(source_path, &current)?;
        if stripped != current {
            current = stripped;
            changed = true;
        }
    }

    Ok(SourceTransformOutput {
        code: current,
        changed,
        added_packages: added_packages.into_iter().collect(),
        warnings,
    })
}

fn is_typescript_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts") {
            return false;
        }
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "ts" | "tsx" | "mts" | "cts"
            )
        })
}

fn source_type_for_path(path: &Path) -> SourceType {
    let mut source_type = SourceType::from_path(path).unwrap_or_else(|_| SourceType::tsx());
    if source_type.is_javascript() && !source_type.is_jsx() {
        source_type = source_type.with_jsx(true);
    }
    source_type.with_module(true)
}

fn is_valid_js_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return false;
    }
    !matches!(
        name,
        "await"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "debugger"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "function"
            | "if"
            | "implements"
            | "import"
            | "in"
            | "instanceof"
            | "interface"
            | "let"
            | "new"
            | "null"
            | "package"
            | "private"
            | "protected"
            | "public"
            | "return"
            | "static"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "with"
            | "yield"
    )
}

struct AstDepthChecker {
    depth: usize,
    max_depth: usize,
}

impl<'a> Visit<'a> for AstDepthChecker {
    fn enter_node(&mut self, _kind: AstKind<'a>) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
    }

    fn leave_node(&mut self, _kind: AstKind<'a>) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn check_ast_depth(program: &Program<'_>, max_depth: usize) -> Result<(), ()> {
    let mut checker = AstDepthChecker {
        depth: 0,
        max_depth,
    };
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        checker.visit_program(program);
    })) {
        Ok(()) => Ok(()),
        Err(payload) => {
            if payload.is::<TransformDepthExceeded>() {
                Err(())
            } else {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

fn apply_icon_and_class_transforms(
    source_path: &Path,
    source: &str,
    options: &SourceTransformOptions,
) -> Result<(String, bool, BTreeSet<String>, Vec<String>), String> {
    crate::scanner::with_oxc_stack_floor(|stack_floor_opt| {
        let Some(stack_floor) = stack_floor_opt else {
            return Ok((
                source.to_string(),
                false,
                BTreeSet::new(),
                vec![format!(
                    "skipped AST transform for '{}': insufficient stack headroom",
                    source_path.display()
                )],
            ));
        };
        let allocator = Allocator::default();
        let source_type = source_type_for_path(source_path);
        let parsed = Parser::new(&allocator, source, source_type)
            .with_options(ParseOptions {
                stack_floor,
                speculation_budget: crate::scanner::parse_speculation_budget(source),
                ..ParseOptions::default()
            })
            .parse();
        if parsed.stack_exhausted || parsed.speculation_budget_exhausted {
            return Ok((
                source.to_string(),
                false,
                BTreeSet::new(),
                vec![format!(
                    "skipped AST transform for '{}': parser nesting or speculation budget exceeded",
                    source_path.display()
                )],
            ));
        }
        if parsed.diagnostics.has_errors() {
            return Ok((source.to_string(), false, BTreeSet::new(), Vec::new()));
        }

        let program = &parsed.program;
        let mut edits: Vec<SpanEdit> = Vec::new();
        let mut added_packages = BTreeSet::new();
        let mut warnings = Vec::new();

        // 1. Detect IconPlaceholder import bindings, existing imports by module source,
        // and all occupied top-level local names (to avoid duplicate-binding collisions).
        let mut placeholder_local_names: BTreeSet<String> = BTreeSet::new();
        struct PlaceholderImportDecl {
            span: Span,
            source_span: Span,
            has_other_specs: bool,
            default_spec_end: Option<usize>,
            named_spec_spans: Vec<(Span, bool)>,
        }
        struct ExistingNamedImport {
            last_named_spec_end: usize,
            /// Maps imported export name -> local binding name across ALL value
            /// `import` declarations from the same module.
            imported_to_local: BTreeMap<String, String>,
        }
        let mut placeholder_import_decls: Vec<PlaceholderImportDecl> = Vec::new();
        let mut existing_named_imports: BTreeMap<String, ExistingNamedImport> = BTreeMap::new();
        let mut occupied_locals: BTreeSet<String> = BTreeSet::new();

        for stmt in &program.body {
            let Statement::ImportDeclaration(decl) = stmt else {
                continue;
            };
            let Some(module_src) = decl.source.value.as_str() else {
                continue;
            };
            let is_placeholder_import = module_src.contains("icon-placeholder");
            if is_placeholder_import {
                let mut has_other_specs = false;
                let mut default_spec_end: Option<usize> = None;
                let mut named_spec_spans: Vec<(Span, bool)> = Vec::new();
                if let Some(specs) = &decl.specifiers {
                    for spec in specs {
                        match spec {
                            ImportDeclarationSpecifier::ImportSpecifier(named) => {
                                let imported = named.imported.name().as_str();
                                let local = named.local.name.as_str();
                                if imported == "IconPlaceholder" {
                                    placeholder_local_names.insert(local.to_string());
                                    named_spec_spans.push((named.span, true));
                                } else {
                                    has_other_specs = true;
                                    occupied_locals.insert(local.to_string());
                                    named_spec_spans.push((named.span, false));
                                }
                            }
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                                has_other_specs = true;
                                occupied_locals.insert(def.local.name.as_str().to_string());
                                default_spec_end = Some(def.span.end as usize);
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                                has_other_specs = true;
                                occupied_locals.insert(ns.local.name.as_str().to_string());
                            }
                        }
                    }
                }
                placeholder_import_decls.push(PlaceholderImportDecl {
                    span: decl.span,
                    source_span: decl.source.span,
                    has_other_specs,
                    default_spec_end,
                    named_spec_spans,
                });
            } else if let Some(specs) = &decl.specifiers {
                let decl_is_type = decl.import_kind.is_type();
                let mut last_named_spec_end: Option<usize> = None;
                let mut decl_pairs: Vec<(String, String)> = Vec::new();
                for spec in specs {
                    match spec {
                        ImportDeclarationSpecifier::ImportSpecifier(named) => {
                            let local = named.local.name.as_str().to_string();
                            // Record ALL imported local names (including `import type`
                            // and inline `import { type Foo }`) in `occupied_locals`,
                            // while excluding type-only imports from value reuse.
                            occupied_locals.insert(local.clone());
                            if !decl_is_type {
                                last_named_spec_end = Some(named.span.end as usize);
                                if !named.import_kind.is_type() {
                                    let imported = named.imported.name().as_str().to_string();
                                    decl_pairs.push((imported, local));
                                }
                            }
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                            occupied_locals.insert(def.local.name.as_str().to_string());
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                            occupied_locals.insert(ns.local.name.as_str().to_string());
                        }
                    }
                }
                if !decl_is_type && let Some(end) = last_named_spec_end {
                    let entry = existing_named_imports
                        .entry(module_src.to_string())
                        .or_insert_with(|| ExistingNamedImport {
                            last_named_spec_end: end,
                            imported_to_local: BTreeMap::new(),
                        });
                    entry.last_named_spec_end = end;
                    for (imported, local) in decl_pairs {
                        entry.imported_to_local.entry(imported).or_insert(local);
                    }
                }
            }
        }

        // Collect all declared/bound identifiers across every scope (including
        // `export default function/class`, TypeScript enums/interfaces/type
        // aliases, and inner-scope params/locals) ONLY when the file imports
        // `IconPlaceholder`, so non-icon files skip the extra AST walk.
        let mut inner_bindings: BTreeSet<String> = BTreeSet::new();
        if !placeholder_local_names.is_empty() {
            let mut binding_collector = AllBindingCollector {
                occupied_locals: &mut occupied_locals,
                inner_bindings: &mut inner_bindings,
                scope_depth: 0,
                depth: 0,
                max_depth: MAX_AST_DEPTH,
            };
            let collect_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
                binding_collector.visit_program(program);
            }));
            match collect_res {
                Ok(()) => {}
                Err(payload) => {
                    if payload.is::<TransformDepthExceeded>() {
                        return Ok((
                            source.to_string(),
                            false,
                            BTreeSet::new(),
                            vec![format!(
                                "skipped AST transform for '{}': AST nesting depth exceeded cap ({MAX_AST_DEPTH})",
                                source_path.display()
                            )],
                        ));
                    }
                    std::panic::resume_unwind(payload);
                }
            }
        }

        // 2. Visit AST to collect JSX IconPlaceholder replacements and className / cn / cva / tv edits.
        let lib_name = options
            .icon_library
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("lucide");
        let icon_spec = resolve_icon_library(lib_name);

        let existing_import_map: BTreeMap<String, BTreeMap<String, String>> =
            existing_named_imports
                .iter()
                .map(|(k, v)| (k.clone(), v.imported_to_local.clone()))
                .collect();

        let mut visitor = TransformVisitor {
            source,
            options,
            placeholder_local_names: &placeholder_local_names,
            icon_lib_name: lib_name,
            icon_spec: icon_spec.as_ref(),
            existing_imports: &existing_import_map,
            occupied_locals: &mut occupied_locals,
            inner_bindings: &inner_bindings,
            assigned_icon_locals: BTreeMap::new(),
            edits: &mut edits,
            needed_imports: BTreeMap::new(),
            used_packages: BTreeSet::new(),
            unresolved_placeholder_count: 0,
            non_jsx_placeholder_uses: 0,
            warnings: &mut warnings,
            in_class_expr: false,
            depth: 0,
            max_depth: MAX_AST_DEPTH,
        };
        let walk_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            visitor.visit_program(program);
        }));
        match walk_res {
            Ok(()) => {}
            Err(payload) => {
                if payload.is::<TransformDepthExceeded>() {
                    return Ok((
                        source.to_string(),
                        false,
                        BTreeSet::new(),
                        vec![format!(
                            "skipped AST transform for '{}': AST nesting depth exceeded cap ({MAX_AST_DEPTH})",
                            source_path.display()
                        )],
                    ));
                }
                std::panic::resume_unwind(payload);
            }
        }

        let needed_imports = visitor.needed_imports;
        let used_packages = visitor.used_packages;
        let unresolved_placeholder_count = visitor.unresolved_placeholder_count;
        let non_jsx_placeholder_uses = visitor.non_jsx_placeholder_uses;

        // 3. Always emit imports and `added_packages` for resolved placeholders,
        // even if another placeholder in the same file was unresolved. Only remove
        // the `IconPlaceholder` import binding when no unresolved placeholders or
        // non-JSX uses remain.
        added_packages.extend(used_packages);

        let mut inserted_imports_text = String::new();
        for (pkg, specs) in &needed_imports {
            let formatted: Vec<String> = specs
                .iter()
                .map(|(imported, local)| {
                    if imported == local {
                        imported.clone()
                    } else {
                        format!("{imported} as {local}")
                    }
                })
                .collect();
            if formatted.is_empty() {
                continue;
            }
            if let Some(existing) = existing_named_imports.get(pkg) {
                edits.push(SpanEdit {
                    start: existing.last_named_spec_end,
                    end: existing.last_named_spec_end,
                    replacement: format!(", {}", formatted.join(", ")),
                });
            } else {
                inserted_imports_text.push_str(&format!(
                    "import {{ {} }} from \"{pkg}\"\n",
                    formatted.join(", ")
                ));
            }
        }

        let can_remove_placeholder_import =
            unresolved_placeholder_count == 0 && non_jsx_placeholder_uses == 0;

        if !placeholder_import_decls.is_empty() {
            if can_remove_placeholder_import {
                for (idx, decl) in placeholder_import_decls.iter().enumerate() {
                    let start = decl.span.start as usize;
                    let mut end = decl.span.end as usize;
                    if !decl.has_other_specs {
                        if source[end..].starts_with("\r\n") {
                            end += 2;
                        } else if source[end..].starts_with('\n') {
                            end += 1;
                        }
                        let replacement = if idx == 0 {
                            inserted_imports_text.clone()
                        } else {
                            String::new()
                        };
                        edits.push(SpanEdit {
                            start,
                            end,
                            replacement,
                        });
                    } else {
                        if idx == 0 && !inserted_imports_text.is_empty() {
                            edits.push(SpanEdit {
                                start,
                                end: start,
                                replacement: inserted_imports_text.clone(),
                            });
                        }
                        // Remove only the `IconPlaceholder` named specifier(s) using AST spans,
                        // never touching trailing `with { ... }` import attributes.
                        let kept_specs: Vec<&str> = decl
                            .named_spec_spans
                            .iter()
                            .filter(|(_, is_ph)| !*is_ph)
                            .map(|(sp, _)| &source[sp.start as usize..sp.end as usize])
                            .collect();
                        if kept_specs.is_empty() {
                            // E.g. `import DefaultExport, { IconPlaceholder } from "..."`
                            if let Some(def_end) = decl.default_spec_end {
                                let clause_end = decl.source_span.start as usize;
                                let between = &source[def_end..clause_end];
                                if let Some(rel_close) = between.rfind('}') {
                                    edits.push(SpanEdit {
                                        start: def_end,
                                        end: def_end + rel_close + 1,
                                        replacement: String::new(),
                                    });
                                }
                            }
                        } else if let (Some((first_sp, _)), Some((last_sp, _))) =
                            (decl.named_spec_spans.first(), decl.named_spec_spans.last())
                        {
                            // Rewrite the entire named specifier list in ONE non-overlapping
                            // span edit so 2+ `IconPlaceholder` specifiers never collide.
                            edits.push(SpanEdit {
                                start: first_sp.start as usize,
                                end: last_sp.end as usize,
                                replacement: kept_specs.join(", "),
                            });
                        }
                    }
                }
            } else if !inserted_imports_text.is_empty() {
                let first_start = placeholder_import_decls[0].span.start as usize;
                edits.push(SpanEdit {
                    start: first_start,
                    end: first_start,
                    replacement: inserted_imports_text,
                });
            }
        }

        if edits.is_empty() {
            return Ok((source.to_string(), false, added_packages, warnings));
        }

        let updated = apply_span_edits(source, edits)?;
        let changed = updated != source;
        Ok((updated, changed, added_packages, warnings))
    })
}

fn apply_span_edits(source: &str, mut edits: Vec<SpanEdit>) -> Result<String, String> {
    edits.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let delta: isize = edits
        .iter()
        .map(|e| e.replacement.len() as isize - e.end.saturating_sub(e.start) as isize)
        .sum();
    let capacity = (source.len() as isize + delta).max(0) as usize;
    let mut out = String::with_capacity(capacity);
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor || edit.start > edit.end || edit.end > source.len() {
            return Err("overlapping AST transform span edits".to_string());
        }
        out.push_str(&source[cursor..edit.start]);
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    out.push_str(&source[cursor..]);
    Ok(out)
}

fn property_key_name<'a>(key: &'a PropertyKey<'a>) -> Option<&'a str> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
        PropertyKey::StaticStringLiteral(lit) | PropertyKey::StringLiteral(lit) => {
            lit.value.as_str()
        }
        _ => None,
    }
}

fn unwrap_object_expr<'a, 'b>(expr: &'b Expression<'a>) -> Option<&'b ObjectExpression<'a>> {
    match expr {
        Expression::ObjectExpression(obj) => Some(obj),
        Expression::ParenthesizedExpression(p) => unwrap_object_expr(&p.expression),
        Expression::TSAsExpression(a) => unwrap_object_expr(&a.expression),
        Expression::TSSatisfiesExpression(s) => unwrap_object_expr(&s.expression),
        Expression::TSNonNullExpression(n) => unwrap_object_expr(&n.expression),
        _ => None,
    }
}

fn unwrap_array_expr<'a, 'b>(
    expr: &'b Expression<'a>,
) -> Option<&'b oxc_ast::ast::ArrayExpression<'a>> {
    match expr {
        Expression::ArrayExpression(arr) => Some(arr),
        Expression::ParenthesizedExpression(p) => unwrap_array_expr(&p.expression),
        Expression::TSAsExpression(a) => unwrap_array_expr(&a.expression),
        Expression::TSSatisfiesExpression(s) => unwrap_array_expr(&s.expression),
        Expression::TSNonNullExpression(n) => unwrap_array_expr(&n.expression),
        _ => None,
    }
}

struct AllBindingCollector<'a> {
    occupied_locals: &'a mut BTreeSet<String>,
    inner_bindings: &'a mut BTreeSet<String>,
    scope_depth: usize,
    depth: usize,
    max_depth: usize,
}

fn is_nested_binding_scope(kind: AstKind<'_>) -> bool {
    matches!(
        kind,
        AstKind::Function(_)
            | AstKind::ArrowFunctionExpression(_)
            | AstKind::BlockStatement(_)
            | AstKind::CatchClause(_)
            | AstKind::Class(_)
            | AstKind::ForStatement(_)
            | AstKind::ForInStatement(_)
            | AstKind::ForOfStatement(_)
            | AstKind::StaticBlock(_)
            | AstKind::SwitchStatement(_)
            | AstKind::TSModuleBlock(_)
    )
}

impl<'a> Visit<'a> for AllBindingCollector<'a> {
    fn enter_node(&mut self, kind: AstKind<'a>) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
        if is_nested_binding_scope(kind) {
            self.scope_depth += 1;
        }
    }

    fn leave_node(&mut self, kind: AstKind<'a>) {
        if is_nested_binding_scope(kind) {
            self.scope_depth = self.scope_depth.saturating_sub(1);
        }
        self.depth = self.depth.saturating_sub(1);
    }

    fn visit_binding_identifier(&mut self, ident: &oxc_ast::ast::BindingIdentifier<'a>) {
        let name = ident.name.as_str();
        self.occupied_locals.insert(name.to_string());
        if self.scope_depth > 0 {
            self.inner_bindings.insert(name.to_string());
        }
    }

    fn visit_ts_enum_declaration(&mut self, decl: &oxc_ast::ast::TSEnumDeclaration<'a>) {
        self.occupied_locals
            .insert(decl.id.name.as_str().to_string());
        walk::walk_ts_enum_declaration(self, decl);
    }

    fn visit_ts_interface_declaration(&mut self, decl: &oxc_ast::ast::TSInterfaceDeclaration<'a>) {
        self.occupied_locals
            .insert(decl.id.name.as_str().to_string());
        walk::walk_ts_interface_declaration(self, decl);
    }

    fn visit_ts_type_alias_declaration(&mut self, decl: &oxc_ast::ast::TSTypeAliasDeclaration<'a>) {
        self.occupied_locals
            .insert(decl.id.name.as_str().to_string());
        walk::walk_ts_type_alias_declaration(self, decl);
    }
}

fn is_uppercase_jsx_identifier(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
}

fn icon_alias_prefix(icon_lib_name: &str) -> &'static str {
    match icon_lib_name {
        "lucide" => "Lucide",
        "tabler" => "Tabler",
        "phosphor" => "Phosphor",
        "remixicon" => "Remix",
        "radix" => "Radix",
        "hugeicons" => "Hugeicons",
        _ => "Icon",
    }
}

struct PlaceholderRefCounter<'a> {
    placeholder_local_names: &'a BTreeSet<String>,
    count: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> Visit<'a> for PlaceholderRefCounter<'a> {
    fn enter_node(&mut self, _kind: AstKind<'a>) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
    }

    fn leave_node(&mut self, _kind: AstKind<'a>) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn visit_identifier_reference(&mut self, ident: &IdentifierReference<'a>) {
        if self.placeholder_local_names.contains(ident.name.as_str()) {
            self.count += 1;
        }
    }
}

struct TransformVisitor<'a> {
    source: &'a str,
    options: &'a SourceTransformOptions,
    placeholder_local_names: &'a BTreeSet<String>,
    icon_lib_name: &'a str,
    icon_spec: Option<&'a IconLibrarySpec>,
    existing_imports: &'a BTreeMap<String, BTreeMap<String, String>>,
    occupied_locals: &'a mut BTreeSet<String>,
    inner_bindings: &'a BTreeSet<String>,
    assigned_icon_locals: BTreeMap<(String, String), String>,
    edits: &'a mut Vec<SpanEdit>,
    needed_imports: BTreeMap<String, BTreeMap<String, String>>,
    used_packages: BTreeSet<String>,
    unresolved_placeholder_count: usize,
    non_jsx_placeholder_uses: usize,
    warnings: &'a mut Vec<String>,
    in_class_expr: bool,
    depth: usize,
    max_depth: usize,
}

impl<'a> TransformVisitor<'a> {
    fn maybe_transform_js_string_literal(&mut self, span: Span, value: &str) {
        let Some(transformed) = transform_class_list(value, self.options) else {
            return;
        };
        let raw = &self.source[span.start as usize..span.end as usize];
        let quote = raw.chars().next().unwrap_or('"');
        let escaped = escape_js_string_literal(&transformed, quote);
        self.edits.push(SpanEdit {
            start: span.start as usize,
            end: span.end as usize,
            replacement: format!("{quote}{escaped}{quote}"),
        });
    }

    fn maybe_transform_jsx_string_literal(&mut self, span: Span) {
        let raw = &self.source[span.start as usize..span.end as usize];
        if raw.len() < 2 {
            return;
        }
        let quote = raw.chars().next().unwrap_or('"');
        let inner = &raw[quote.len_utf8()..raw.len() - quote.len_utf8()];
        let Some(transformed) = transform_class_list(inner, self.options) else {
            return;
        };
        // JSX attribute string literals do not interpret JS backslash escapes,
        // so emit raw transformed text without JS escaping (preserving e.g. `\201C`).
        self.edits.push(SpanEdit {
            start: span.start as usize,
            end: span.end as usize,
            replacement: format!("{quote}{transformed}{quote}"),
        });
    }

    fn visit_cva_call(&mut self, call: &CallExpression<'a>) {
        // Arg 0: base class list.
        if let Some(first) = call.arguments.first() {
            match first {
                Argument::SpreadElement(spread) => {
                    self.visit_class_expression(&spread.argument, false);
                }
                _ => {
                    if let Some(expr) = first.as_expression() {
                        self.visit_class_expression(expr, false);
                    }
                }
            }
        }
        // Arg 1: config object — ONLY transform `variants.<group>.<key>` values
        // and `class`/`className` values inside `compoundVariants` elements.
        let Some(second_expr) = call.arguments.get(1).and_then(Argument::as_expression) else {
            return;
        };
        let Some(config_obj) = unwrap_object_expr(second_expr) else {
            return;
        };
        for prop in &config_obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            match property_key_name(&p.key) {
                Some("variants") => {
                    if let Some(variants_obj) = unwrap_object_expr(&p.value) {
                        for group_prop in &variants_obj.properties {
                            let ObjectPropertyKind::ObjectProperty(gp) = group_prop else {
                                continue;
                            };
                            if let Some(group_obj) = unwrap_object_expr(&gp.value) {
                                for opt_prop in &group_obj.properties {
                                    let ObjectPropertyKind::ObjectProperty(op) = opt_prop else {
                                        continue;
                                    };
                                    self.visit_class_expression(&op.value, false);
                                }
                            }
                        }
                    }
                }
                Some("compoundVariants") => {
                    if let Some(arr) = unwrap_array_expr(&p.value) {
                        for elem in &arr.elements {
                            let Some(elem_expr) = elem.as_expression() else {
                                continue;
                            };
                            let Some(cv_obj) = unwrap_object_expr(elem_expr) else {
                                continue;
                            };
                            for cv_prop in &cv_obj.properties {
                                let ObjectPropertyKind::ObjectProperty(cp) = cv_prop else {
                                    continue;
                                };
                                if matches!(property_key_name(&cp.key), Some("class" | "className"))
                                {
                                    self.visit_class_expression(&cp.value, false);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_class_or_slot_map(&mut self, expr: &Expression<'a>) {
        if let Some(slot_obj) = unwrap_object_expr(expr) {
            for prop in &slot_obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    self.visit_class_expression(&p.value, false);
                }
            }
        } else {
            self.visit_class_expression(expr, false);
        }
    }

    /// Visits `tailwind-variants` object-first `tv({ base, slots, variants, compoundVariants, compoundSlots })`.
    fn visit_tv_call(&mut self, call: &CallExpression<'a>) {
        let Some(first_expr) = call.arguments.first().and_then(Argument::as_expression) else {
            return;
        };
        let Some(config_obj) = unwrap_object_expr(first_expr) else {
            return;
        };
        for prop in &config_obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            match property_key_name(&p.key) {
                Some("base") => {
                    self.visit_class_expression(&p.value, false);
                }
                Some("slots") => {
                    if let Some(slots_obj) = unwrap_object_expr(&p.value) {
                        for slot_prop in &slots_obj.properties {
                            if let ObjectPropertyKind::ObjectProperty(sp) = slot_prop {
                                self.visit_class_expression(&sp.value, false);
                            }
                        }
                    }
                }
                Some("variants") => {
                    if let Some(variants_obj) = unwrap_object_expr(&p.value) {
                        for group_prop in &variants_obj.properties {
                            let ObjectPropertyKind::ObjectProperty(gp) = group_prop else {
                                continue;
                            };
                            if let Some(group_obj) = unwrap_object_expr(&gp.value) {
                                for opt_prop in &group_obj.properties {
                                    let ObjectPropertyKind::ObjectProperty(op) = opt_prop else {
                                        continue;
                                    };
                                    self.visit_class_or_slot_map(&op.value);
                                }
                            }
                        }
                    }
                }
                Some("compoundVariants" | "compoundSlots") => {
                    if let Some(arr) = unwrap_array_expr(&p.value) {
                        for elem in &arr.elements {
                            let Some(elem_expr) = elem.as_expression() else {
                                continue;
                            };
                            let Some(cv_obj) = unwrap_object_expr(elem_expr) else {
                                continue;
                            };
                            for cv_prop in &cv_obj.properties {
                                let ObjectPropertyKind::ObjectProperty(cp) = cv_prop else {
                                    continue;
                                };
                                if matches!(property_key_name(&cp.key), Some("class" | "className"))
                                {
                                    self.visit_class_or_slot_map(&cp.value);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_class_helper_call(&mut self, call: &CallExpression<'a>, allow_object_map: bool) {
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(spread) => {
                    self.visit_class_expression(&spread.argument, allow_object_map);
                }
                _ => {
                    if let Some(expr) = arg.as_expression() {
                        self.visit_class_expression(expr, allow_object_map);
                    }
                }
            }
        }
    }

    fn visit_class_expression(&mut self, expr: &Expression<'a>, allow_object_map: bool) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
        match expr {
            Expression::StringLiteral(lit) => {
                if let Some(val) = lit.value.as_str() {
                    self.maybe_transform_js_string_literal(lit.span, val);
                }
            }
            Expression::TemplateLiteral(tpl) => {
                self.transform_template_literal(tpl, allow_object_map);
            }
            Expression::ConditionalExpression(cond) => {
                self.visit_class_expression(&cond.consequent, allow_object_map);
                self.visit_class_expression(&cond.alternate, allow_object_map);
            }
            Expression::LogicalExpression(logical) => {
                self.visit_class_expression(&logical.left, allow_object_map);
                self.visit_class_expression(&logical.right, allow_object_map);
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let Some(el_expr) = elem.as_expression() {
                        self.visit_class_expression(el_expr, allow_object_map);
                    }
                }
            }
            Expression::ObjectExpression(obj) if allow_object_map => {
                // For `cn`/`clsx`/`cx` boolean object maps like `cn({ "hidden block": cond })`,
                // transform ONLY string keys and never the boolean condition values.
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop
                        && let PropertyKey::StaticStringLiteral(lit)
                        | PropertyKey::StringLiteral(lit) = &p.key
                        && let Some(val) = lit.value.as_str()
                    {
                        self.maybe_transform_js_string_literal(lit.span, val);
                    }
                }
            }
            Expression::CallExpression(call) => {
                if let Expression::Identifier(callee) = &call.callee {
                    match callee.name.as_str() {
                        "cva" => self.visit_cva_call(call),
                        "tv" => self.visit_tv_call(call),
                        "cn" | "clsx" | "cx" => self.visit_class_helper_call(call, true),
                        "twMerge" => self.visit_class_helper_call(call, false),
                        _ => {}
                    }
                }
            }
            Expression::ParenthesizedExpression(paren) => {
                self.visit_class_expression(&paren.expression, allow_object_map);
            }
            Expression::TSAsExpression(as_expr) => {
                self.visit_class_expression(&as_expr.expression, allow_object_map);
            }
            Expression::TSSatisfiesExpression(sat) => {
                self.visit_class_expression(&sat.expression, allow_object_map);
            }
            Expression::TSNonNullExpression(nn) => {
                self.visit_class_expression(&nn.expression, allow_object_map);
            }
            _ => {}
        }
        self.depth = self.depth.saturating_sub(1);
    }

    fn transform_template_literal(&mut self, tpl: &TemplateLiteral<'a>, allow_object_map: bool) {
        for (idx, quasi) in tpl.quasis.iter().enumerate() {
            let raw_text = &self.source[quasi.span.start as usize..quasi.span.end as usize];
            // Do not transform leading non-whitespace fragments immediately following
            // `${expr}` (e.g. `px` in `w-${x}px`) because they continue the interpolated token.
            let skip_leading =
                if idx > 0 && !raw_text.is_empty() && !raw_text.starts_with(char::is_whitespace) {
                    raw_text.find(char::is_whitespace).unwrap_or(raw_text.len())
                } else {
                    0
                };
            let tail = &raw_text[skip_leading..];
            if let Some(transformed) = transform_class_list(tail, self.options) {
                self.edits.push(SpanEdit {
                    start: quasi.span.start as usize + skip_leading,
                    end: quasi.span.end as usize,
                    replacement: transformed,
                });
            }
        }
        for (idx, expr) in tpl.expressions.iter().enumerate() {
            let prev_raw = tpl.quasis.get(idx).map_or("", |q| {
                &self.source[q.span.start as usize..q.span.end as usize]
            });
            let next_raw = tpl.quasis.get(idx + 1).map_or("", |q| {
                &self.source[q.span.start as usize..q.span.end as usize]
            });
            // When adjacent to non-whitespace quasi text (e.g. `` `flex${active ? " ml-2" : ""}` ``
            // vs `` `bg-${dark ? "black" : "white"}` ``), only transform interpolated
            // string literals that provide whitespace separation on the required side(s).
            let need_leading_ws = !prev_raw.is_empty() && !prev_raw.ends_with(char::is_whitespace);
            let need_trailing_ws =
                !next_raw.is_empty() && !next_raw.starts_with(char::is_whitespace);
            if need_leading_ws || need_trailing_ws {
                self.visit_boundary_template_expr(expr, need_leading_ws, need_trailing_ws);
            } else {
                self.visit_class_expression(expr, allow_object_map);
            }
        }
    }

    fn visit_boundary_template_expr(
        &mut self,
        expr: &Expression<'a>,
        need_leading_ws: bool,
        need_trailing_ws: bool,
    ) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
        match expr {
            Expression::StringLiteral(lit) => {
                if let Some(val) = lit.value.as_str() {
                    let leading_ok = !need_leading_ws || val.starts_with(char::is_whitespace);
                    let trailing_ok = !need_trailing_ws || val.ends_with(char::is_whitespace);
                    if leading_ok && trailing_ok {
                        self.maybe_transform_js_string_literal(lit.span, val);
                    }
                }
            }
            Expression::ConditionalExpression(cond) => {
                let mut ref_counter = PlaceholderRefCounter {
                    placeholder_local_names: self.placeholder_local_names,
                    count: 0,
                    depth: self.depth,
                    max_depth: self.max_depth,
                };
                ref_counter.visit_expression(&cond.test);
                self.non_jsx_placeholder_uses += ref_counter.count;
                self.visit_boundary_template_expr(
                    &cond.consequent,
                    need_leading_ws,
                    need_trailing_ws,
                );
                self.visit_boundary_template_expr(
                    &cond.alternate,
                    need_leading_ws,
                    need_trailing_ws,
                );
            }
            Expression::LogicalExpression(logical) => {
                if matches!(logical.operator, oxc_ast::ast::LogicalOperator::And) {
                    let mut ref_counter = PlaceholderRefCounter {
                        placeholder_local_names: self.placeholder_local_names,
                        count: 0,
                        depth: self.depth,
                        max_depth: self.max_depth,
                    };
                    ref_counter.visit_expression(&logical.left);
                    self.non_jsx_placeholder_uses += ref_counter.count;
                    self.visit_boundary_template_expr(
                        &logical.right,
                        need_leading_ws,
                        need_trailing_ws,
                    );
                } else {
                    self.visit_boundary_template_expr(
                        &logical.left,
                        need_leading_ws,
                        need_trailing_ws,
                    );
                    self.visit_boundary_template_expr(
                        &logical.right,
                        need_leading_ws,
                        need_trailing_ws,
                    );
                }
            }
            Expression::ParenthesizedExpression(paren) => {
                self.visit_boundary_template_expr(
                    &paren.expression,
                    need_leading_ws,
                    need_trailing_ws,
                );
            }
            Expression::TSAsExpression(as_expr) => {
                self.visit_boundary_template_expr(
                    &as_expr.expression,
                    need_leading_ws,
                    need_trailing_ws,
                );
            }
            Expression::TSSatisfiesExpression(sat) => {
                self.visit_boundary_template_expr(
                    &sat.expression,
                    need_leading_ws,
                    need_trailing_ws,
                );
            }
            Expression::TSNonNullExpression(nn) => {
                self.visit_boundary_template_expr(
                    &nn.expression,
                    need_leading_ws,
                    need_trailing_ws,
                );
            }
            _ => {
                let mut ref_counter = PlaceholderRefCounter {
                    placeholder_local_names: self.placeholder_local_names,
                    count: 0,
                    depth: self.depth,
                    max_depth: self.max_depth,
                };
                ref_counter.visit_expression(expr);
                self.non_jsx_placeholder_uses += ref_counter.count;
            }
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// Resolves a local JSX binding name for `(pkg, imported_name)`, reusing any
    /// existing non-type uppercase import of `imported_name` from `pkg`, and
    /// guaranteeing an uppercase JSX identifier that does not collide with any
    /// occupied binding across the file.
    fn resolve_icon_local_binding(&mut self, pkg: &str, imported_name: &str) -> String {
        self.used_packages.insert(pkg.to_string());
        if let Some(existing_local) = self
            .existing_imports
            .get(pkg)
            .and_then(|m| m.get(imported_name))
            .filter(|local| {
                is_uppercase_jsx_identifier(local) && !self.inner_bindings.contains(local.as_str())
            })
        {
            return existing_local.clone();
        }
        let key = (pkg.to_string(), imported_name.to_string());
        if let Some(existing) = self.assigned_icon_locals.get(&key) {
            return existing.clone();
        }
        let local_name = if is_uppercase_jsx_identifier(imported_name)
            && !self.occupied_locals.contains(imported_name)
        {
            imported_name.to_string()
        } else {
            let prefix = icon_alias_prefix(self.icon_lib_name);
            let mut chars = imported_name.chars();
            let capitalized = match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            };
            let base = format!("{prefix}{capitalized}");
            if !self.occupied_locals.contains(&base) {
                base
            } else {
                let mut n = 2usize;
                loop {
                    let cand = format!("{base}{n}");
                    if !self.occupied_locals.contains(&cand) {
                        break cand;
                    }
                    n += 1;
                }
            }
        };
        self.occupied_locals.insert(local_name.clone());
        self.assigned_icon_locals.insert(key, local_name.clone());
        self.needed_imports
            .entry(pkg.to_string())
            .or_default()
            .insert(imported_name.to_string(), local_name.clone());
        local_name
    }

    fn try_replace_icon_placeholder(&mut self, elem: &JSXElement<'a>) -> bool {
        let ident_name = match &elem.opening_element.name {
            JSXElementName::Identifier(ident) => ident.name.as_str(),
            JSXElementName::IdentifierReference(ident) => ident.name.as_str(),
            _ => return false,
        };
        if !self.placeholder_local_names.contains(ident_name) {
            return false;
        }
        let Some(spec) = self.icon_spec else {
            self.unresolved_placeholder_count += 1;
            self.warnings.push(format!(
                "unsupported iconLibrary '{}' in components.json; cannot replace <{ident_name} />",
                self.icon_lib_name
            ));
            return false;
        };

        let mut chosen_icon: Option<String> = None;
        let mut preserved_attrs: Vec<String> = Vec::new();
        let mut dynamic_prop = false;

        for attr in &elem.opening_element.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    let attr_name = match &a.name {
                        JSXAttributeName::Identifier(id) => id.name.as_str(),
                        JSXAttributeName::NamespacedName(_) => "",
                    };
                    if ICON_LIBRARY_ATTRS.contains(&attr_name) {
                        if attr_name == spec.attr_name {
                            match &a.value {
                                Some(JSXAttributeValue::StringLiteral(s)) => {
                                    chosen_icon = s.value.as_str().map(str::to_string);
                                }
                                Some(JSXAttributeValue::ExpressionContainer(ec)) => {
                                    if let Some(Expression::StringLiteral(s)) =
                                        ec.expression.as_expression()
                                    {
                                        chosen_icon = s.value.as_str().map(str::to_string);
                                    } else {
                                        dynamic_prop = true;
                                    }
                                }
                                _ => {
                                    dynamic_prop = true;
                                }
                            }
                        }
                    } else {
                        let attr_span = a.span();
                        let raw_attr =
                            self.source[attr_span.start as usize..attr_span.end as usize].trim();
                        let transformed_attr = if matches!(attr_name, "className" | "class") {
                            match &a.value {
                                Some(JSXAttributeValue::StringLiteral(s)) => {
                                    let raw_lit =
                                        &self.source[s.span.start as usize..s.span.end as usize];
                                    let quote = raw_lit.chars().next().unwrap_or('"');
                                    let inner = if raw_lit.len() >= 2 {
                                        &raw_lit[quote.len_utf8()..raw_lit.len() - quote.len_utf8()]
                                    } else {
                                        ""
                                    };
                                    if let Some(new_cls) = transform_class_list(inner, self.options)
                                    {
                                        format!("{attr_name}={quote}{new_cls}{quote}")
                                    } else {
                                        raw_attr.to_string()
                                    }
                                }
                                Some(JSXAttributeValue::ExpressionContainer(ec)) => {
                                    if let Some(expr) = ec.expression.as_expression() {
                                        let mut inner_edits: Vec<SpanEdit> = Vec::new();
                                        std::mem::swap(self.edits, &mut inner_edits);
                                        let prev = self.in_class_expr;
                                        self.in_class_expr = true;
                                        self.visit_class_expression(expr, true);
                                        self.in_class_expr = prev;
                                        std::mem::swap(self.edits, &mut inner_edits);
                                        if inner_edits.is_empty() {
                                            raw_attr.to_string()
                                        } else {
                                            let base = attr_span.start as usize;
                                            let raw_full =
                                                &self.source[base..attr_span.end as usize];
                                            let rebased: Vec<SpanEdit> = inner_edits
                                                .into_iter()
                                                .filter(|e| {
                                                    e.start >= base
                                                        && e.end <= attr_span.end as usize
                                                })
                                                .map(|e| SpanEdit {
                                                    start: e.start - base,
                                                    end: e.end - base,
                                                    replacement: e.replacement,
                                                })
                                                .collect();
                                            apply_span_edits(raw_full, rebased).map_or_else(
                                                |_| raw_attr.to_string(),
                                                |s| s.trim().to_string(),
                                            )
                                        }
                                    } else {
                                        raw_attr.to_string()
                                    }
                                }
                                _ => raw_attr.to_string(),
                            }
                        } else {
                            raw_attr.to_string()
                        };
                        preserved_attrs.push(transformed_attr);
                    }
                }
                JSXAttributeItem::SpreadAttribute(spread) => {
                    let s = spread.span();
                    preserved_attrs.push(
                        self.source[s.start as usize..s.end as usize]
                            .trim()
                            .to_string(),
                    );
                }
            }
        }

        if dynamic_prop {
            self.unresolved_placeholder_count += 1;
            self.warnings.push(format!(
                "cannot statically replace <{ident_name} {}=... /> with dynamic expression",
                spec.attr_name
            ));
            return false;
        }

        let Some(icon_name) = chosen_icon.filter(|s| !s.is_empty()) else {
            self.unresolved_placeholder_count += 1;
            self.warnings.push(format!(
                "icon placeholder <{ident_name} /> is missing a '{}' attribute for configured iconLibrary",
                spec.attr_name
            ));
            return false;
        };

        if !is_valid_js_identifier(&icon_name) {
            self.unresolved_placeholder_count += 1;
            self.warnings.push(format!(
                "icon placeholder <{ident_name} {}={:?} /> is not a valid JSX identifier",
                spec.attr_name, icon_name
            ));
            return false;
        }

        // Count any references to `placeholder_local_names` inside preserved
        // attributes (e.g. `fallback={IconPlaceholder}` or spread args) so we
        // keep the import binding whenever it is still referenced.
        let mut ref_counter = PlaceholderRefCounter {
            placeholder_local_names: self.placeholder_local_names,
            count: 0,
            depth: self.depth,
            max_depth: self.max_depth,
        };
        for attr in &elem.opening_element.attributes {
            match attr {
                JSXAttributeItem::Attribute(a) => {
                    let attr_name = match &a.name {
                        JSXAttributeName::Identifier(id) => id.name.as_str(),
                        JSXAttributeName::NamespacedName(_) => "",
                    };
                    if !ICON_LIBRARY_ATTRS.contains(&attr_name)
                        && let Some(val) = &a.value
                    {
                        ref_counter.visit_jsx_attribute_value(val);
                    }
                }
                JSXAttributeItem::SpreadAttribute(spread) => {
                    ref_counter.visit_expression(&spread.argument);
                }
            }
        }
        self.non_jsx_placeholder_uses += ref_counter.count;

        let local_icon = self.resolve_icon_local_binding(spec.package_name, &icon_name);

        let replacement = if let Some((wrapper_pkg, wrapper_name)) = spec.wrapper_component {
            let local_wrapper = self.resolve_icon_local_binding(wrapper_pkg, wrapper_name);
            let mut attrs = vec![format!("icon={{{local_icon}}}")];
            attrs.extend(preserved_attrs);
            format!("<{local_wrapper} {} />", attrs.join(" "))
        } else if preserved_attrs.is_empty() {
            format!("<{local_icon} />")
        } else {
            format!("<{local_icon} {} />", preserved_attrs.join(" "))
        };

        self.edits.push(SpanEdit {
            start: elem.span.start as usize,
            end: elem.span.end as usize,
            replacement,
        });
        true
    }
}

impl<'a> Visit<'a> for TransformVisitor<'a> {
    fn enter_node(&mut self, _kind: AstKind<'a>) {
        self.depth += 1;
        if self.depth > self.max_depth {
            std::panic::resume_unwind(Box::new(TransformDepthExceeded));
        }
    }

    fn leave_node(&mut self, _kind: AstKind<'a>) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn visit_identifier_reference(&mut self, ident: &IdentifierReference<'a>) {
        if self.placeholder_local_names.contains(ident.name.as_str()) {
            self.non_jsx_placeholder_uses += 1;
        }
    }

    fn visit_export_specifier(&mut self, spec: &ExportSpecifier<'a>) {
        let name = spec.local.name().as_str();
        if self.placeholder_local_names.contains(name) {
            self.non_jsx_placeholder_uses += 1;
        }
    }

    fn visit_jsx_element(&mut self, elem: &JSXElement<'a>) {
        if self.try_replace_icon_placeholder(elem) {
            return;
        }
        walk::walk_jsx_element(self, elem);
    }

    fn visit_jsx_attribute(&mut self, attr: &oxc_ast::ast::JSXAttribute<'a>) {
        let is_class_attr = matches!(
            &attr.name,
            JSXAttributeName::Identifier(id) if id.name.as_str() == "className" || id.name.as_str() == "class"
        );
        if is_class_attr {
            match &attr.value {
                Some(JSXAttributeValue::StringLiteral(lit)) => {
                    self.maybe_transform_jsx_string_literal(lit.span);
                    return;
                }
                Some(JSXAttributeValue::ExpressionContainer(ec)) => {
                    if let Some(expr) = ec.expression.as_expression() {
                        let prev = self.in_class_expr;
                        self.in_class_expr = true;
                        self.visit_class_expression(expr, true);
                        self.in_class_expr = prev;
                        return;
                    }
                }
                _ => {}
            }
        }
        walk::walk_jsx_attribute(self, attr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if !self.in_class_expr
            && let Expression::Identifier(callee) = &call.callee
        {
            match callee.name.as_str() {
                "cva" => {
                    let prev = self.in_class_expr;
                    self.in_class_expr = true;
                    self.visit_cva_call(call);
                    self.in_class_expr = prev;
                    return;
                }
                "tv" => {
                    let prev = self.in_class_expr;
                    self.in_class_expr = true;
                    self.visit_tv_call(call);
                    self.in_class_expr = prev;
                    return;
                }
                "cn" | "clsx" | "cx" => {
                    let prev = self.in_class_expr;
                    self.in_class_expr = true;
                    self.visit_class_helper_call(call, true);
                    self.in_class_expr = prev;
                    return;
                }
                "twMerge" => {
                    let prev = self.in_class_expr;
                    self.in_class_expr = true;
                    self.visit_class_helper_call(call, false);
                    self.in_class_expr = prev;
                    return;
                }
                _ => {}
            }
        }
        walk::walk_call_expression(self, call);
    }
}

fn escape_js_string_literal(text: &str, quote: char) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

fn split_utility_modifiers(utility: &str) -> (&str, &str, &str) {
    let (without_trail, trail_imp) = match utility.strip_suffix('!') {
        Some(rest) if !rest.is_empty() => (rest, "!"),
        _ => (utility, ""),
    };
    let (lead, base) = if let Some(rest) = without_trail.strip_prefix("!-") {
        ("!-", rest)
    } else if let Some(rest) = without_trail.strip_prefix("-!") {
        ("-!", rest)
    } else if let Some(rest) = without_trail.strip_prefix('!') {
        ("!", rest)
    } else if let Some(rest) = without_trail.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", without_trail)
    };
    (lead, base, trail_imp)
}

struct RtlListContext<'a> {
    existing_tokens: HashSet<&'a str>,
    left_half_variants: HashSet<&'a str>,
    right_half_variants: HashSet<&'a str>,
    emitted_aux: HashSet<String>,
}

/// Transforms a whitespace-separated Tailwind/shadcn class string according to
/// `options`, returning `Some(new_string)` only if at least one token changed.
pub fn transform_class_list(input: &str, options: &SourceTransformOptions) -> Option<String> {
    if input.trim().is_empty() {
        return None;
    }
    let has_leading_ws = input.starts_with(char::is_whitespace);
    let has_trailing_ws = input.ends_with(char::is_whitespace);
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    let mut rtl_ctx = if options.rtl {
        let mut left_half_variants = HashSet::new();
        let mut right_half_variants = HashSet::new();
        for &tok in &tokens {
            let (variants, utility) = split_variants(tok);
            let (lead, base, _) = split_utility_modifiers(utility);
            if !lead.contains('-') {
                if base == "left-1/2" || base == "start-1/2" {
                    left_half_variants.insert(variants);
                } else if base == "right-1/2" || base == "end-1/2" {
                    right_half_variants.insert(variants);
                }
            }
        }
        Some(RtlListContext {
            existing_tokens: tokens.iter().copied().collect(),
            left_half_variants,
            right_half_variants,
            emitted_aux: HashSet::new(),
        })
    } else {
        None
    };

    let mut out_tokens: Vec<String> = Vec::with_capacity(tokens.len());
    let mut changed = false;

    for &tok in &tokens {
        let mut expanded = transform_single_token(tok, options, rtl_ctx.as_mut());
        if expanded.len() != 1 || expanded[0] != tok {
            changed = true;
        }
        out_tokens.append(&mut expanded);
    }

    if !changed {
        return None;
    }

    let mut result = String::with_capacity(input.len() + 16);
    if has_leading_ws {
        result.push(' ');
    }
    result.push_str(&out_tokens.join(" "));
    if has_trailing_ws {
        result.push(' ');
    }
    Some(result)
}

fn split_variants(token: &str) -> (&str, &str) {
    // Split on top-level `:` outside `[...]` brackets so arbitrary variants
    // like `[&>svg]:size-4` and `data-[state=open]:bg-accent` stay intact.
    let mut bracket_depth = 0usize;
    let mut last_colon: Option<usize> = None;
    for (idx, ch) in token.char_indices() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ':' if bracket_depth == 0 => last_colon = Some(idx),
            _ => {}
        }
    }
    match last_colon {
        Some(idx) => (&token[..=idx], &token[idx + 1..]),
        None => ("", token),
    }
}

fn transform_single_token(
    token: &str,
    options: &SourceTransformOptions,
    rtl_ctx: Option<&mut RtlListContext<'_>>,
) -> Vec<String> {
    let (variants, utility) = split_variants(token);

    // 1. Style heading marker (`cn-font-heading` -> `font-heading`).
    if utility == "cn-font-heading" {
        return apply_prefix_to_tokens(vec![format!("{variants}font-heading")], options);
    }

    // 2. Menu color markers (`cn-menu-target`, `cn-menu-translucent`).
    if utility == "cn-menu-target" {
        let menu_color = options.menu_color.as_deref().map_or("default", str::trim);
        return match menu_color {
            "inverted" | "inverted-translucent" => {
                vec![format!("{variants}dark")]
            }
            _ => Vec::new(),
        };
    }
    if utility == "cn-menu-translucent" {
        let menu_color = options.menu_color.as_deref().map_or("default", str::trim);
        return match menu_color {
            "default-translucent" | "inverted-translucent" => {
                let classes = vec![
                    format!("{variants}bg-popover/70"),
                    format!("{variants}backdrop-blur-2xl"),
                ];
                let expanded = classes
                    .into_iter()
                    .flat_map(|t| apply_css_vars_false(&t, options))
                    .collect();
                apply_prefix_to_tokens(expanded, options)
            }
            _ => Vec::new(),
        };
    }

    // 3. RTL flip marker (`cn-rtl-flip`).
    if utility == "cn-rtl-flip" {
        return if options.rtl {
            apply_prefix_to_tokens(vec![format!("{variants}rtl:rotate-180")], options)
        } else {
            Vec::new()
        };
    }

    // 4. Menu accent (`menuAccent: "bold"` turns accent highlights into primary).
    let mut working = token.to_string();
    if options
        .menu_accent
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("bold"))
        && (variants.contains("focus:") || variants.contains("data-[highlighted]:"))
    {
        if utility == "bg-accent" {
            working = format!("{variants}bg-primary");
        } else if utility == "text-accent-foreground" {
            working = format!("{variants}text-primary-foreground");
        }
    }

    // 5. RTL physical-to-logical utility conversion.
    let mut stage_tokens = if options.rtl {
        apply_rtl_transform(&working, rtl_ctx)
    } else {
        vec![working]
    };

    // 6. `cssVariables: false` semantic color expansion.
    if options.css_variables == Some(false) {
        stage_tokens = stage_tokens
            .into_iter()
            .flat_map(|t| apply_css_vars_false(&t, options))
            .collect();
    }

    // 7. Tailwind prefix (`tw:` in v4, `tw-` in v3).
    apply_prefix_to_tokens(stage_tokens, options)
}

fn apply_rtl_transform(token: &str, rtl_ctx: Option<&mut RtlListContext<'_>>) -> Vec<String> {
    let (variants, utility) = split_variants(token);
    // Preserve utilities that already carry an explicit `ltr:` or `rtl:` variant
    // prefix so e.g. `ltr:ml-2 rtl:mr-2` does not invert.
    if variants.split(':').any(|v| v == "ltr" || v == "rtl") {
        return vec![token.to_string()];
    }
    let (lead, base, trail) = split_utility_modifiers(utility);

    // Direct exact utility swaps.
    let exact = match base {
        "text-left" => Some("text-start"),
        "text-right" => Some("text-end"),
        "float-left" => Some("float-start"),
        "float-right" => Some("float-end"),
        "clear-left" => Some("clear-start"),
        "clear-right" => Some("clear-end"),
        "origin-left" => Some("origin-start"),
        "origin-right" => Some("origin-end"),
        "origin-top-left" => Some("origin-top-start"),
        "origin-top-right" => Some("origin-top-end"),
        "origin-bottom-left" => Some("origin-bottom-start"),
        "origin-bottom-right" => Some("origin-bottom-end"),
        "border-l" => Some("border-s"),
        "border-r" => Some("border-e"),
        "rounded-l" => Some("rounded-s"),
        "rounded-r" => Some("rounded-e"),
        "rounded-tl" => Some("rounded-ss"),
        "rounded-tr" => Some("rounded-se"),
        "rounded-bl" => Some("rounded-es"),
        "rounded-br" => Some("rounded-ee"),
        _ => None,
    };
    if let Some(mapped) = exact {
        return vec![format!("{variants}{lead}{mapped}{trail}")];
    }

    const PREFIX_SWAPS: &[(&str, &str)] = &[
        ("ml-", "ms-"),
        ("mr-", "me-"),
        ("pl-", "ps-"),
        ("pr-", "pe-"),
        ("left-", "start-"),
        ("right-", "end-"),
        ("inset-l-", "inset-s-"),
        ("inset-r-", "inset-e-"),
        ("border-l-", "border-s-"),
        ("border-r-", "border-e-"),
        ("rounded-l-", "rounded-s-"),
        ("rounded-r-", "rounded-e-"),
        ("rounded-tl-", "rounded-ss-"),
        ("rounded-tr-", "rounded-se-"),
        ("rounded-bl-", "rounded-es-"),
        ("rounded-br-", "rounded-ee-"),
        ("scroll-ml-", "scroll-ms-"),
        ("scroll-mr-", "scroll-me-"),
        ("scroll-pl-", "scroll-ps-"),
        ("scroll-pr-", "scroll-pe-"),
    ];
    for &(from, to) in PREFIX_SWAPS {
        if let Some(rest) = base.strip_prefix(from) {
            return vec![format!("{variants}{lead}{to}{rest}{trail}")];
        }
    }

    let push_unique_aux = |aux: String, ctx: Option<&mut RtlListContext<'_>>| -> Vec<String> {
        let already_present = match ctx {
            Some(c) => {
                c.existing_tokens.contains(aux.as_str()) || !c.emitted_aux.insert(aux.clone())
            }
            None => false,
        };
        if already_present {
            vec![token.to_string()]
        } else {
            vec![token.to_string(), aux]
        }
    };

    // Preserve horizontal centering on dialogs/popovers when `left-1/2` flips to
    // `start-1/2` (or `right-1/2` flips to `end-1/2`).
    if base == "translate-x-1/2"
        && let Some(ctx) = rtl_ctx
    {
        if lead.contains('-') && ctx.left_half_variants.contains(variants) {
            let pos_lead = lead.replace('-', "");
            let aux = format!("{variants}rtl:{pos_lead}translate-x-1/2{trail}");
            return push_unique_aux(aux, Some(ctx));
        }
        if !lead.contains('-') && ctx.right_half_variants.contains(variants) {
            let aux = format!("{variants}rtl:{lead}-translate-x-1/2{trail}");
            return push_unique_aux(aux, Some(ctx));
        }
        return vec![token.to_string()];
    }

    if base.starts_with("space-x-") && !base.ends_with("-reverse") {
        return push_unique_aux(format!("{variants}rtl:space-x-reverse"), rtl_ctx);
    }
    if (base == "divide-x" || base.starts_with("divide-x-")) && !base.ends_with("-reverse") {
        return push_unique_aux(format!("{variants}rtl:divide-x-reverse"), rtl_ctx);
    }

    vec![token.to_string()]
}

fn apply_css_vars_false(token: &str, options: &SourceTransformOptions) -> Vec<String> {
    if options.css_variables != Some(false) {
        return vec![token.to_string()];
    }
    let palette = match options
        .base_color
        .as_deref()
        .map_or("neutral", str::trim)
        .to_ascii_lowercase()
        .as_str()
    {
        "slate" => "slate",
        "gray" => "gray",
        "zinc" => "zinc",
        "stone" => "stone",
        _ => "neutral",
    };
    let (variants, utility) = split_variants(token);
    let (util_base, opacity) = match utility.split_once('/') {
        Some((u, op)) => (u, Some(op)),
        None => (utility, None),
    };
    let (prefix_kind, color_name) = if let Some(c) = util_base.strip_prefix("bg-") {
        ("bg", c)
    } else if let Some(c) = util_base.strip_prefix("text-") {
        ("text", c)
    } else if let Some(c) = util_base.strip_prefix("border-") {
        ("border", c)
    } else if let Some(c) = util_base.strip_prefix("ring-") {
        ("ring", c)
    } else if let Some(c) = util_base.strip_prefix("outline-") {
        ("outline", c)
    } else if let Some(c) = util_base.strip_prefix("fill-") {
        ("fill", c)
    } else if let Some(c) = util_base.strip_prefix("stroke-") {
        ("stroke", c)
    } else {
        return vec![token.to_string()];
    };

    let pair: Option<(String, String)> = match color_name {
        "background" | "card" | "popover" => Some(("white".to_string(), format!("{palette}-950"))),
        "foreground" | "card-foreground" | "popover-foreground" => {
            Some((format!("{palette}-950"), format!("{palette}-50")))
        }
        "primary" => Some((format!("{palette}-900"), format!("{palette}-50"))),
        "primary-foreground" => Some((format!("{palette}-50"), format!("{palette}-900"))),
        "secondary" | "muted" | "accent" => {
            Some((format!("{palette}-100"), format!("{palette}-800")))
        }
        "secondary-foreground" | "accent-foreground" => {
            Some((format!("{palette}-900"), format!("{palette}-50")))
        }
        "muted-foreground" => Some((format!("{palette}-500"), format!("{palette}-400"))),
        "destructive" => Some(("red-500".to_string(), "red-900".to_string())),
        "destructive-foreground" => Some((format!("{palette}-50"), format!("{palette}-50"))),
        "border" | "input" => Some((format!("{palette}-200"), format!("{palette}-800"))),
        "ring" => Some((format!("{palette}-950"), format!("{palette}-300"))),
        _ => None,
    };

    let Some((light, dark)) = pair else {
        return vec![token.to_string()];
    };
    let op_suffix = opacity.map_or_else(String::new, |o| format!("/{o}"));
    if variants.contains("dark:") {
        vec![format!("{variants}{prefix_kind}-{dark}{op_suffix}")]
    } else {
        vec![
            format!("{variants}{prefix_kind}-{light}{op_suffix}"),
            format!("dark:{variants}{prefix_kind}-{dark}{op_suffix}"),
        ]
    }
}

fn apply_prefix_to_tokens(tokens: Vec<String>, options: &SourceTransformOptions) -> Vec<String> {
    let Some(raw_prefix) = options
        .tailwind_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return tokens;
    };
    let is_v4 = match options.tailwind_version {
        Some(TailwindTransformVersion::V4) => true,
        Some(TailwindTransformVersion::V3) => false,
        None => !raw_prefix.ends_with('-'),
    };
    tokens
        .into_iter()
        .map(|tok| apply_prefix_to_single_token(&tok, raw_prefix, is_v4))
        .collect()
}

fn apply_prefix_to_single_token(token: &str, raw_prefix: &str, is_v4: bool) -> String {
    if token.is_empty() || token.starts_with("cn-") {
        return token.to_string();
    }
    if is_v4 {
        let p = raw_prefix.trim_end_matches(':');
        let prefixed = format!("{p}:");
        if token.starts_with(&prefixed) || token == "dark" {
            return token.to_string();
        }
        format!("{prefixed}{token}")
    } else {
        let (variants, utility) = split_variants(token);
        if utility == "dark"
            || utility.starts_with(raw_prefix)
            || utility
                .strip_prefix('-')
                .is_some_and(|u| u.starts_with(raw_prefix))
            || utility
                .strip_prefix('!')
                .is_some_and(|u| u.starts_with(raw_prefix))
        {
            return token.to_string();
        }
        if let Some(rest) = utility.strip_prefix('!') {
            if let Some(neg_rest) = rest.strip_prefix('-') {
                format!("{variants}!-{raw_prefix}{neg_rest}")
            } else {
                format!("{variants}!{raw_prefix}{rest}")
            }
        } else if let Some(neg_rest) = utility.strip_prefix('-') {
            format!("{variants}-{raw_prefix}{neg_rest}")
        } else {
            format!("{variants}{raw_prefix}{utility}")
        }
    }
}

/// Strips TypeScript syntax while preserving JSX elements (`tsx: false`).
pub fn strip_typescript_preserving_jsx(source_path: &Path, source: &str) -> Result<String, String> {
    if source.len() > MAX_TRANSFORM_FILE_BYTES {
        return Err(format!(
            "cannot strip TypeScript from '{}': file exceeds {} byte cap",
            source_path.display(),
            MAX_TRANSFORM_FILE_BYTES
        ));
    }
    crate::scanner::with_oxc_stack_floor(|stack_floor_opt| {
        let Some(stack_floor) = stack_floor_opt else {
            return Err(format!(
                "cannot strip TypeScript from '{}': insufficient stack headroom",
                source_path.display()
            ));
        };
        let allocator = Allocator::default();
        let source_type = source_type_for_path(source_path);
        let parsed = Parser::new(&allocator, source, source_type)
            .with_options(ParseOptions {
                stack_floor,
                speculation_budget: crate::scanner::parse_speculation_budget(source),
                ..ParseOptions::default()
            })
            .parse();
        if parsed.stack_exhausted || parsed.speculation_budget_exhausted {
            return Err(format!(
                "cannot strip TypeScript from '{}': parser nesting or speculation budget exceeded",
                source_path.display()
            ));
        }
        if parsed.diagnostics.has_errors() {
            let msg = parsed
                .diagnostics
                .errors()
                .next()
                .map_or_else(|| "parse error".to_string(), |d| format!("{d:?}"));
            return Err(format!(
                "failed to parse TypeScript in '{}': {msg}",
                source_path.display()
            ));
        }

        if check_ast_depth(&parsed.program, MAX_AST_DEPTH).is_err() {
            return Err(format!(
                "cannot strip TypeScript from '{}': AST nesting depth exceeded cap ({MAX_AST_DEPTH})",
                source_path.display()
            ));
        }

        let mut program = parsed.program;
        let semantic = SemanticBuilder::new()
            .with_check_syntax_error(true)
            .with_enum_eval(true)
            .with_excess_capacity(2.0)
            .build(&program);
        if semantic.diagnostics.has_errors() {
            let msg = semantic
                .diagnostics
                .errors()
                .next()
                .map_or_else(|| "semantic error".to_string(), |d| format!("{d:?}"));
            return Err(format!(
                "failed to analyze TypeScript in '{}': {msg}",
                source_path.display()
            ));
        }

        let transform_options = TransformOptions {
            cwd: source_path
                .parent()
                .map_or_else(std::path::PathBuf::new, Path::to_path_buf),
            typescript: TypeScriptOptions {
                only_remove_type_imports: false,
                ..TypeScriptOptions::default()
            },
            jsx: JsxOptions::disable(),
            env: oxc_transformer::EnvOptions {
                module: Module::Preserve,
                ..Default::default()
            },
            ..TransformOptions::default()
        };

        let transformed = Transformer::new(&allocator, source_path, &transform_options)
            .build_with_scoping(semantic.semantic.into_scoping(), &mut program);
        if transformed.diagnostics.has_errors() {
            let msg = transformed
                .diagnostics
                .errors()
                .next()
                .map_or_else(|| "transform error".to_string(), |d| format!("{d:?}"));
            return Err(format!(
                "failed to strip TypeScript in '{}': {msg}",
                source_path.display()
            ));
        }

        let codegen_options = CodegenOptions {
            indent_char: IndentChar::Space,
            indent_width: 2,
            ..CodegenOptions::default()
        };
        let generated = Codegen::new()
            .with_options(codegen_options)
            .build(&program)
            .code;
        Ok(generated)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_icon_placeholder_and_heading_marker() {
        let src = r#"import * as React from "react"
import { IconPlaceholder } from "@/app/(create)/components/icon-placeholder"

export function DialogClose() {
  return (
    <button className="cn-font-heading text-sm">
      <IconPlaceholder lucide="XIcon" tabler="IconX" className="size-4" />
    </button>
  )
}
"#;
        let out = transform_source_file(
            Path::new("dialog.tsx"),
            src,
            &SourceTransformOptions {
                icon_library: Some("lucide".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(out.changed);
        assert!(!out.code.contains("icon-placeholder"), "{}", out.code);
        assert!(
            out.code.contains(r#"import { XIcon } from "lucide-react""#),
            "{}",
            out.code
        );
        assert!(
            out.code.contains(r#"<XIcon className="size-4" />"#),
            "{}",
            out.code
        );
        assert!(
            out.code.contains(r#"className="font-heading text-sm""#),
            "{}",
            out.code
        );
        assert_eq!(out.added_packages, vec!["lucide-react".to_string()]);
        assert!(out.warnings.is_empty());
    }

    #[test]
    fn applies_rtl_prefix_css_vars_false_menu_color_and_tsx_stripping() {
        let src = r#"export function Chip({ a }: { a: string }) {
  return <i className="flex ml-2 left-1/2 cn-rtl-flip bg-popover text-muted-foreground cn-menu-target cn-menu-translucent">{a}</i>
}
"#;
        let out = transform_source_file(
            Path::new("chip.tsx"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".into()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                css_variables: Some(false),
                base_color: Some("neutral".into()),
                menu_color: Some("inverted-translucent".into()),
                strip_typescript: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(out.changed);
        assert!(!out.code.contains(": string"), "{}", out.code);
        assert!(out.code.contains("tw:flex"), "{}", out.code);
        assert!(out.code.contains("tw:ms-2"), "{}", out.code);
        assert!(out.code.contains("tw:start-1/2"), "{}", out.code);
        assert!(out.code.contains("tw:rtl:rotate-180"), "{}", out.code);
        assert!(!out.code.contains("cn-menu-target"), "{}", out.code);
        assert!(!out.code.contains("cn-menu-translucent"), "{}", out.code);
        assert!(out.code.contains("tw:bg-white"), "{}", out.code);
        assert!(out.code.contains("tw:text-neutral-500"), "{}", out.code);
    }

    #[test]
    fn cva_targets_only_class_positions_and_cn_transforms_object_keys() {
        let src = r#"const badge = cva("flex ml-2", {
  variants: {
    align: {
      "text-left": "text-left pl-2",
    },
  },
  compoundVariants: [
    { align: "text-left", className: "mr-2", class: "pr-2" },
  ],
  defaultVariants: {
    align: "text-left",
  },
});
const cls = cn("ml-1", { "hidden pl-2": isOpen }, helperFn("ml-4"));
"#;
        let out = transform_source_file(
            Path::new("badge.tsx"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".into()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            out.code.contains(r#"cva("tw:flex tw:ms-2""#),
            "{}",
            out.code
        );
        // Variant key stays untouched; variant value is transformed.
        assert!(
            out.code.contains(r#""text-left": "tw:text-start tw:ps-2""#),
            "{}",
            out.code
        );
        // compoundVariants discriminant stays untouched; className & class transform.
        assert!(
            out.code
                .contains(r#"{ align: "text-left", className: "tw:me-2", class: "tw:pe-2" }"#),
            "{}",
            out.code
        );
        // defaultVariants stays untouched.
        assert!(
            out.code
                .contains("defaultVariants: {\n    align: \"text-left\""),
            "{}",
            out.code
        );
        // cn object key transforms; arbitrary helperFn arg stays untouched.
        assert!(
            out.code.contains(r#""tw:hidden tw:ps-2": isOpen"#),
            "{}",
            out.code
        );
        assert!(out.code.contains(r#"helperFn("ml-4")"#), "{}", out.code);
    }

    #[test]
    fn prefixes_bare_group_peer_and_preserves_mid_token_template_and_jsx_backslashes() {
        let src = r#"export function Widget({ x }: { x: number }) {
  return (
    <div className="group peer dark content-['\201C'] flex">
      <span className={`w-${x}px ml-2`} />
    </div>
  );
}
"#;
        let out = transform_source_file(
            Path::new("widget.tsx"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".into()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            out.code
                .contains(r#"className="tw:group tw:peer dark tw:content-['\201C'] tw:flex""#),
            "{}",
            out.code
        );
        assert!(
            !out.code.contains(r#"\\201C"#),
            "JSX backslash must not double-escape: {}",
            out.code
        );
        assert!(
            out.code.contains("`tw:w-${x}px tw:ms-2`"),
            "mid-token template continuation must not be prefixed: {}",
            out.code
        );
    }

    #[test]
    fn rtl_handles_centered_dialogs_important_modifier_and_idempotency() {
        let opts = SourceTransformOptions {
            rtl: true,
            ..Default::default()
        };
        let centered = transform_class_list(
            "fixed left-1/2 -translate-x-1/2 !ml-2 space-x-2 divide-x",
            &opts,
        )
        .expect("should transform");
        assert_eq!(
            centered,
            "fixed start-1/2 -translate-x-1/2 rtl:translate-x-1/2 !ms-2 space-x-2 rtl:space-x-reverse divide-x rtl:divide-x-reverse"
        );
        // Re-running RTL transform must be strictly idempotent.
        assert_eq!(transform_class_list(&centered, &opts), None);
    }

    #[test]
    fn icon_placeholder_handles_partial_resolution_aliased_imports_mixed_with_clause_and_validation()
     {
        let src = r#"import { X as MyX } from "lucide-react" with { type: "esm" }
import { keepHelper, IconPlaceholder } from "@/components/icon-placeholder" with { type: "esm" }

export function Panel({ dyn }: { dyn: string }) {
  return (
    <div>
      <IconPlaceholder lucide="X" className={cn("ml-2")} class="mr-2" />
      <IconPlaceholder lucide="Plus" />
      <IconPlaceholder lucide={dyn} />
      <IconPlaceholder lucide="Not Valid!" />
      {keepHelper()}
    </div>
  )
}
"#;
        let out = transform_source_file(
            Path::new("panel.tsx"),
            src,
            &SourceTransformOptions {
                icon_library: Some("lucide".into()),
                rtl: true,
                ..Default::default()
            },
        )
        .unwrap();
        // Existing `X as MyX` is reused directly while new `Plus` is inserted inside
        // `{ ... }`, never inside the trailing `with { ... }` import attributes.
        assert!(
            out.code
                .contains(r#"import { X as MyX, Plus } from "lucide-react" with { type: "esm" }"#),
            "{}",
            out.code
        );
        assert_eq!(out.added_packages, vec!["lucide-react".to_string()]);
        // Resolved placeholder transformed both `className={cn(...)}` and `class="..."`.
        assert!(
            out.code
                .contains(r#"<MyX className={cn("ms-2")} class="me-2" />"#),
            "{}",
            out.code
        );
        assert!(out.code.contains("<Plus />"), "{}", out.code);
        // Unresolved placeholders kept the `IconPlaceholder` import intact and emitted warnings.
        assert!(out.code.contains("IconPlaceholder"), "{}", out.code);
        assert!(out.warnings.len() >= 2, "{:?}", out.warnings);

        // When all placeholders resolve cleanly in a mixed import with `with { ... }`,
        // only the `IconPlaceholder` specifier is removed.
        let clean_src = r#"import { keepHelper, IconPlaceholder } from "@/components/icon-placeholder" with { type: "esm" }
export const C = () => <IconPlaceholder lucide="Check" />;
"#;
        let clean_out = transform_source_file(
            Path::new("clean.tsx"),
            clean_src,
            &SourceTransformOptions {
                icon_library: Some("lucide".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            clean_out.code.contains(
                r#"import { keepHelper } from "@/components/icon-placeholder" with { type: "esm" }"#
            ),
            "{}",
            clean_out.code
        );
        assert!(
            clean_out
                .code
                .contains(r#"import { Check } from "lucide-react""#),
            "{}",
            clean_out.code
        );
    }

    #[test]
    fn ts_stripping_skips_dts_supports_jsx_in_js_and_handles_enums() {
        // .d.ts files must never be emptied when strip_typescript is enabled.
        let dts = "export interface Props { label: string }\n";
        let dts_out = transform_source_file(
            Path::new("types.d.ts"),
            dts,
            &SourceTransformOptions {
                strip_typescript: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(dts_out.code, dts);

        // .js files containing JSX parse and transform cleanly.
        let js_jsx = r#"export const Btn = () => <button className="ml-2">Go</button>;"#;
        let js_out = transform_source_file(
            Path::new("btn.js"),
            js_jsx,
            &SourceTransformOptions {
                rtl: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            js_out.code.contains(r#"className="ms-2""#),
            "{}",
            js_out.code
        );

        // TypeScript enums compile cleanly with enum evaluation enabled.
        let enum_src = r#"export enum Dir { Left = "L", Right = "R" }
export const C = ({ d }: { d: Dir }) => <span>{d}</span>;
"#;
        let enum_out = transform_source_file(
            Path::new("dir.tsx"),
            enum_src,
            &SourceTransformOptions {
                strip_typescript: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(enum_out.code.contains("Dir"), "{}", enum_out.code);
        assert!(!enum_out.code.contains(": Dir"), "{}", enum_out.code);
    }

    #[test]
    fn pathological_nesting_and_flat_chains_bail_safely_without_stack_overflow() {
        let opts = SourceTransformOptions {
            rtl: true,
            strip_typescript: true,
            ..Default::default()
        };

        // Deeply nested brackets (60,000 levels).
        let deep_brackets = format!("{}{}", "[".repeat(60_000), "]".repeat(60_000));
        let res1 = transform_source_file(Path::new("deep.tsx"), &deep_brackets, &opts);
        assert!(res1.is_err() || !res1.unwrap().warnings.is_empty());

        // Deeply nested flat binary expression chain (`1+1+1...`).
        let flat_chain = format!("export const x = {};", vec!["1"; 4_000].join("+"));
        let res2 = transform_source_file(Path::new("chain.tsx"), &flat_chain, &opts);
        assert!(res2.is_err() || !res2.unwrap().warnings.is_empty());

        // Nested generic `<T>` (~21 KiB) hitting speculation / depth budget.
        let nested_generics = format!(
            "type A = {}number{};",
            "Box<".repeat(4_000),
            ">".repeat(4_000)
        );
        let res3 = transform_source_file(Path::new("gen.tsx"), &nested_generics, &opts);
        assert!(res3.is_err() || !res3.unwrap().warnings.is_empty());
    }

    #[test]
    fn tv_object_first_transforms_base_slots_variants_and_compound_classes_only() {
        let src = r#"import { tv } from "tailwind-variants";
const card = tv({
  base: "flex ml-2",
  slots: {
    header: "pl-4 text-left",
    body: "pr-2",
  },
  variants: {
    size: {
      sm: { header: "ml-1", body: "mr-1" },
      lg: "pl-6",
    },
  },
  compoundVariants: [
    { size: "sm", class: "ml-3" },
    { size: "lg", className: { body: "pr-4" } },
  ],
  compoundSlots: [
    { slots: ["header", "body"], size: "sm", class: "pl-2" },
  ],
  defaultVariants: {
    size: "sm",
  },
});
"#;
        let out = transform_source_file(
            Path::new("card.ts"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".to_string()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            out.code.contains(r#"base: "tw:flex tw:ms-2""#),
            "{}",
            out.code
        );
        assert!(
            out.code.contains(r#"header: "tw:ps-4 tw:text-start""#),
            "{}",
            out.code
        );
        assert!(out.code.contains(r#"body: "tw:pe-2""#), "{}", out.code);
        assert!(
            out.code
                .contains(r#"sm: { header: "tw:ms-1", body: "tw:me-1" }"#),
            "{}",
            out.code
        );
        assert!(out.code.contains(r#"lg: "tw:ps-6""#), "{}", out.code);
        assert!(
            out.code.contains(r#"{ size: "sm", class: "tw:ms-3" }"#),
            "{}",
            out.code
        );
        assert!(
            out.code
                .contains(r#"{ size: "lg", className: { body: "tw:pe-4" } }"#),
            "{}",
            out.code
        );
        assert!(
            out.code
                .contains(r#"{ slots: ["header", "body"], size: "sm", class: "tw:ps-2" }"#),
            "{}",
            out.code
        );
        assert!(out.code.contains(r#"size: "sm""#), "{}", out.code);
        assert!(!out.code.contains(r#""tw:sm""#), "{}", out.code);
        assert!(!out.code.contains(r#""tw:header""#), "{}", out.code);
    }

    #[test]
    fn mid_token_template_expressions_and_explicit_ltr_rtl_variants_are_preserved() {
        let src = r#"export const Box = ({ dark }: { dark: boolean }) => (
  <div className={`bg-${dark ? "black" : "white"} ${dark ? "ml-2" : "mr-2"} ltr:ml-4 rtl:mr-4 ml-6`} />
);"#;
        let out = transform_source_file(
            Path::new("box.tsx"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".to_string()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                ..Default::default()
            },
        )
        .unwrap();
        // Mid-token expression `"black"` / `"white"` must NOT be prefixed.
        assert!(
            out.code.contains(r#"${dark ? "black" : "white"}"#),
            "{}",
            out.code
        );
        // Standalone token expression IS transformed.
        assert!(
            out.code.contains(r#"${dark ? "tw:ms-2" : "tw:me-2"}"#),
            "{}",
            out.code
        );
        // Explicit `ltr:` and `rtl:` variants must NOT flip; bare `ml-6` DOES flip.
        assert!(out.code.contains("tw:ltr:ml-4"), "{}", out.code);
        assert!(out.code.contains("tw:rtl:mr-4"), "{}", out.code);
        assert!(out.code.contains("tw:ms-6"), "{}", out.code);
    }

    #[test]
    fn icon_imports_merge_declarations_skip_type_alias_collisions_and_rewrite_multi_placeholders() {
        // 1. Merge multiple imports from `lucide-react`, skip `type` specifiers,
        // avoid reusing `Camera as Check` for `Check`, and alias colliding `Command` from `cmdk`.
        let src = r#"import { type LucideIcon, Camera as Check } from "lucide-react";
import { Plus } from "lucide-react";
import { Command } from "cmdk";
import { keep, IconPlaceholder as A, IconPlaceholder as B } from "@/components/icon-placeholder" with { type: "json" };

export function Toolbar() {
  return (
    <div>
      <A lucide="Plus" />
      <A lucide="Check" />
      <B lucide="Command" />
      {keep}
      {Command}
    </div>
  );
}
"#;
        let out = transform_source_file(
            Path::new("toolbar.tsx"),
            src,
            &SourceTransformOptions {
                icon_library: Some("lucide".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        // `Plus` reused existing import; `Check` and `Command` imported with safe aliases!
        assert!(out.code.contains("<Plus />"), "{}", out.code);
        assert!(out.code.contains("<LucideCheck />"), "{}", out.code);
        assert!(out.code.contains("<LucideCommand />"), "{}", out.code);
        assert!(out.code.contains("Check as LucideCheck"), "{}", out.code);
        assert!(
            out.code.contains("Command as LucideCommand"),
            "{}",
            out.code
        );
        // Mixed import with 2+ IconPlaceholder specifiers cleanly rewritten keeping `keep` & `with`.
        assert!(
            out.code.contains(
                r#"import { keep } from "@/components/icon-placeholder" with { type: "json" };"#
            ),
            "{}",
            out.code
        );
        assert!(!out.code.contains("IconPlaceholder"), "{}", out.code);

        // 2. Preserved attribute referencing the placeholder binding keeps its import!
        let src_ref = r#"import { IconPlaceholder as Ph } from "@/components/icon-placeholder";
export const C = () => <Ph lucide="Check" fallback={Ph} />;
"#;
        let out_ref = transform_source_file(
            Path::new("ref.tsx"),
            src_ref,
            &SourceTransformOptions {
                icon_library: Some("lucide".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            out_ref.code.contains("<Check fallback={Ph} />"),
            "{}",
            out_ref.code
        );
        assert!(
            out_ref.code.contains("IconPlaceholder as Ph"),
            "still-referenced binding must keep its import:\n{}",
            out_ref.code
        );
    }

    #[test]
    fn icon_aliases_avoid_type_imports_default_exports_ts_decls_inner_bindings_and_lowercase_tags()
    {
        let src = r#"import type { Check } from "other-types";
import { type AlertCircle } from "lucide-react";
import { IconPlaceholder } from "@/components/icon-placeholder";

interface Bell { id: string }
type Home = string;
enum Shield { A = "a" }

export default function Search({ Star }: { Star: string }) {
  const Heart = "h";
  return (
    <div>
      <IconPlaceholder lucide="Check" />
      <IconPlaceholder lucide="AlertCircle" />
      <IconPlaceholder lucide="Search" />
      <IconPlaceholder lucide="Bell" />
      <IconPlaceholder lucide="Home" />
      <IconPlaceholder lucide="Shield" />
      <IconPlaceholder lucide="Star" />
      <IconPlaceholder lucide="Heart" />
      <IconPlaceholder lucide="check" />
      {Star}{Heart}
    </div>
  );
}
"#;
        let out = transform_source_file(
            Path::new("collisions.tsx"),
            src,
            &SourceTransformOptions {
                icon_library: Some("lucide".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        for expected in [
            "Check as LucideCheck",
            "AlertCircle as LucideAlertCircle",
            "Search as LucideSearch",
            "Bell as LucideBell",
            "Home as LucideHome",
            "Shield as LucideShield",
            "Star as LucideStar",
            "Heart as LucideHeart",
            "<LucideCheck />",
            "<LucideAlertCircle />",
            "<LucideSearch />",
            "<LucideBell />",
            "<LucideHome />",
            "<LucideShield />",
            "<LucideStar />",
            "<LucideHeart />",
        ] {
            assert!(
                out.code.contains(expected),
                "expected `{expected}` in:\n{}",
                out.code
            );
        }
        // Lowercase icon `check` must receive an uppercase JSX alias, never `<check />`.
        assert!(
            !out.code.contains("<check />"),
            "lowercase icon must not emit intrinsic <check />:\n{}",
            out.code
        );
        assert!(
            out.code.contains("check as LucideCheck2") || out.code.contains("check as Lucide"),
            "lowercase icon must be aliased to an uppercase JSX identifier:\n{}",
            out.code
        );
    }

    #[test]
    fn template_literal_transforms_interpolated_string_when_separated_by_own_whitespace() {
        let src = r#"export const Box = ({ active, dark }: { active: boolean; dark: boolean }) => (
  <div className={`flex${active ? " ml-2" : ""} ${active ? "mr-2 " : ""}items-center bg-${dark ? "black" : "white"}`} />
);"#;
        let out = transform_source_file(
            Path::new("tpl.tsx"),
            src,
            &SourceTransformOptions {
                rtl: true,
                tailwind_prefix: Some("tw".to_string()),
                tailwind_version: Some(TailwindTransformVersion::V4),
                ..Default::default()
            },
        )
        .unwrap();
        // Leading/trailing whitespace inside the interpolated literal separates it from adjacent quasis.
        assert!(
            out.code.contains(r#"${active ? " tw:ms-2" : ""}"#),
            "{}",
            out.code
        );
        assert!(
            out.code.contains(r#"${active ? "tw:me-2 " : ""}"#),
            "{}",
            out.code
        );
        // True mid-token interpolation (`bg-${...}`) must still NOT prefix `"black"` / `"white"`.
        assert!(
            out.code.contains(r#"${dark ? "black" : "white"}"#),
            "{}",
            out.code
        );
    }

    #[test]
    fn existing_icon_import_is_not_reused_when_shadowed_in_inner_scope() {
        let src = r#"import { Check as Tick, Star } from "lucide-react";
import { IconPlaceholder } from "@/components/icon-placeholder";

export function Panel({ Tick }: { Tick: string }) {
  const Star = "local-star";
  return (
    <div>
      <IconPlaceholder lucide="Check" />
      <IconPlaceholder lucide="Star" />
      {Tick}{Star}
    </div>
  );
}
"#;
        let out = transform_source_file(
            Path::new("shadowed.tsx"),
            src,
            &SourceTransformOptions {
                icon_library: Some("lucide".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            !out.code.contains("<Tick />"),
            "shadowed alias Tick must not be reused in JSX:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("<Star />"),
            "shadowed binding Star must not be reused in JSX:\n{}",
            out.code
        );
        assert!(out.code.contains("<Check />"), "{}", out.code);
        assert!(out.code.contains("<LucideStar />"), "{}", out.code);
        assert!(out.code.contains("Star as LucideStar"), "{}", out.code);
    }
}
