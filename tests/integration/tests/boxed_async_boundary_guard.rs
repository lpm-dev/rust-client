use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{
    Attribute, ImplItemFn, ItemFn, ItemImpl, ItemMod, ReturnType, Signature, Type, TypeParamBound,
    UseTree, Visibility,
};

// Hot cross-crate boundaries that stay at `opt-level = 3` (or are not yet at
// `"z"`) where unboxed `pub async fn` still duplicates monomorphizations across
// crates under LTO. Every workspace crate configured with `opt-level = "z"` in
// the root `Cargo.toml` is guarded automatically in addition to this list.
const ALWAYS_GUARDED_CRATES: &[&str] = &[
    "lpm-cli-approval",
    "lpm-cli-cache",
    "lpm-cli-install",
    "lpm-registry",
    "lpm-resolver",
    "lpm-sigstore",
];

// `lpm-cli-core` keeps its internal `commands` tree behind private `mod`
// declarations; only `lib.rs` and `pub mod` subtrees are externally reachable.
const PUBLIC_SURFACE_GUARDED_CRATES: &[&str] = &["lpm-cli-core"];

// Axum HTTP handlers must stay `async fn` to satisfy `axum::handler::Handler`;
// the outer `lpm_inspect::start` / `server::start` entry points are boxed so
// handlers instantiate once inside `lpm-inspect` at `opt-level = "z"`.
const EXEMPT_FILES: &[&str] = &[
    "crates/lpm-inspect/src/api.rs",
    "crates/lpm-inspect/src/sse.rs",
    "crates/lpm-inspect/src/ui.rs",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("lpm-integration-tests lives under <repo>/tests/integration")
        .to_path_buf()
}

fn opt_level_z_workspace_crates(root: &Path) -> BTreeSet<String> {
    let manifest_path = root.join("Cargo.toml");
    let raw = std::fs::read_to_string(&manifest_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", manifest_path.display()));
    let doc: toml::Value = toml::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", manifest_path.display()));
    let mut crates = BTreeSet::new();
    let Some(packages) = doc
        .get("profile")
        .and_then(|p| p.get("release"))
        .and_then(|r| r.get("package"))
        .and_then(toml::Value::as_table)
    else {
        return crates;
    };
    for (spec, table) in packages {
        let is_z = table.get("opt-level").and_then(toml::Value::as_str) == Some("z");
        if !is_z {
            continue;
        }
        let name = spec.split('@').next().unwrap_or(spec);
        if root.join("crates").join(name).join("src").is_dir() {
            crates.insert(name.to_string());
        }
    }
    crates
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "tests") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            if path.file_name().is_some_and(|name| name == "tests.rs") {
                continue;
            }
            out.push(path);
        }
    }
}

fn cfg_meta_requires_test(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
    if meta.path.is_ident("test") {
        return true;
    }
    if meta.path.is_ident("all") {
        let mut found = false;
        let _ = meta.parse_nested_meta(|nested| {
            if cfg_meta_requires_test(&nested) {
                found = true;
            } else if nested.input.peek(syn::Token![=]) {
                let _ = nested.value()?.parse::<syn::Expr>()?;
            } else if nested.input.peek(syn::token::Paren) {
                let _ = nested.parse_nested_meta(|_| Ok(()));
            }
            Ok(())
        });
        return found;
    }
    false
}

fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let mut is_test = false;
    let _ = attr.parse_nested_meta(|meta| {
        if cfg_meta_requires_test(&meta) {
            is_test = true;
        } else if meta.input.peek(syn::Token![=]) {
            let _ = meta.value()?.parse::<syn::Expr>()?;
        }
        Ok(())
    });
    is_test
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_cfg_test_attr)
}

struct ImplTraitDetector {
    found: bool,
}

impl<'ast> Visit<'ast> for ImplTraitDetector {
    fn visit_type(&mut self, ty: &'ast Type) {
        if matches!(ty, Type::ImplTrait(_)) {
            self.found = true;
            return;
        }
        visit::visit_type(self, ty);
    }
}

fn has_generic_or_impl_arg(sig: &Signature) -> bool {
    if sig.generics.type_params().next().is_some() || sig.generics.const_params().next().is_some() {
        return true;
    }
    let mut detector = ImplTraitDetector { found: false };
    for input in &sig.inputs {
        detector.visit_fn_arg(input);
        if detector.found {
            return true;
        }
    }
    false
}

fn returns_impl_future(output: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    let Type::ImplTrait(impl_trait) = ty.as_ref() else {
        return false;
    };
    impl_trait.bounds.iter().any(|bound| {
        let TypeParamBound::Trait(trait_bound) = bound else {
            return false;
        };
        trait_bound
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "Future")
    })
}

struct UnboxedPubAsyncVisitor {
    file: String,
    violations: Vec<String>,
}

impl UnboxedPubAsyncVisitor {
    fn check_sig(&mut self, vis: &Visibility, attrs: &[Attribute], sig: &Signature) {
        if has_cfg_test(attrs) {
            return;
        }
        if !matches!(vis, Visibility::Public(_)) {
            return;
        }
        if has_generic_or_impl_arg(sig) {
            return;
        }
        if sig.asyncness.is_some() {
            self.violations
                .push(format!("{}: `pub async fn {}`", self.file, sig.ident));
        } else if returns_impl_future(&sig.output) {
            self.violations.push(format!(
                "{}: `pub fn {} -> impl Future`",
                self.file, sig.ident
            ));
        }
    }
}

impl<'ast> Visit<'ast> for UnboxedPubAsyncVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.check_sig(&node.vis, &node.attrs, &node.sig);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if has_cfg_test(&node.attrs)
            || node.trait_.is_some()
            || node.generics.type_params().next().is_some()
            || node.generics.const_params().next().is_some()
        {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.check_sig(&node.vis, &node.attrs, &node.sig);
    }
}

fn scan_source(relative: &str, source: &str) -> Vec<String> {
    let parsed =
        syn::parse_file(source).unwrap_or_else(|err| panic!("failed to parse {relative}: {err}"));
    if has_cfg_test(&parsed.attrs) {
        return Vec::new();
    }
    let mut visitor = UnboxedPubAsyncVisitor {
        file: relative.to_string(),
        violations: Vec::new(),
    };
    visitor.visit_file(&parsed);
    visitor.violations
}

fn collect_use_paths(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            collect_use_paths(&path.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(name) => {
            let mut full = prefix.clone();
            full.push(name.ident.to_string());
            out.push(full);
        }
        UseTree::Rename(rename) => {
            let mut full = prefix.clone();
            full.push(rename.ident.to_string());
            out.push(full);
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.push(prefix.clone());
            }
        }
        UseTree::Group(group) => {
            for item in &group.items {
                collect_use_paths(item, prefix, out);
            }
        }
    }
}

fn resolve_module_file(base: &Path, name: &str) -> Option<(PathBuf, PathBuf)> {
    let file_cand = base.join(format!("{name}.rs"));
    if file_cand.is_file() {
        return Some((file_cand, base.join(name)));
    }
    let dir_cand = base.join(name).join("mod.rs");
    if dir_cand.is_file() {
        return Some((dir_cand, base.join(name)));
    }
    None
}

fn module_file_for_dir(src_dir: &Path, dir: &Path) -> Option<PathBuf> {
    if dir == src_dir {
        let lib_rs = src_dir.join("lib.rs");
        return lib_rs.is_file().then_some(lib_rs);
    }
    let parent = dir.parent()?;
    let name = dir.file_name()?.to_str()?;
    resolve_module_file(parent, name).map(|(file, _)| file)
}

fn resolve_reexported_module_file(
    src_dir: &Path,
    sub_base: &Path,
    segments: &[String],
) -> Option<PathBuf> {
    let mut dir = sub_base.to_path_buf();
    let mut idx = 0;
    let used_anchor = match segments.first().map(String::as_str) {
        Some("crate") => {
            dir = src_dir.to_path_buf();
            idx = 1;
            true
        }
        Some("self") => {
            idx = 1;
            true
        }
        Some("super") => {
            while segments.get(idx).map(String::as_str) == Some("super") {
                if dir != src_dir
                    && let Some(parent) = dir.parent()
                {
                    dir = parent.to_path_buf();
                }
                idx += 1;
            }
            true
        }
        Some(_) => false,
        None => return None,
    };

    let mut deepest = if used_anchor {
        module_file_for_dir(src_dir, &dir)
    } else {
        None
    };
    for seg in &segments[idx..] {
        if let Some((file, next_dir)) = resolve_module_file(&dir, seg) {
            deepest = Some(file);
            dir = next_dir;
        } else if dir.join(seg).is_dir() {
            dir = dir.join(seg);
        } else {
            break;
        }
    }
    deepest
}

fn collect_public_targets_from_items(
    items: &[syn::Item],
    relative: &str,
    src_dir: &Path,
    sub_base: &Path,
    queue: &mut Vec<PathBuf>,
) {
    for item in items {
        match item {
            syn::Item::Mod(item_mod)
                if matches!(item_mod.vis, Visibility::Public(_))
                    && !has_cfg_test(&item_mod.attrs) =>
            {
                let name = item_mod.ident.to_string();
                if let Some((_, inline_items)) = &item_mod.content {
                    collect_public_targets_from_items(
                        inline_items,
                        relative,
                        src_dir,
                        &sub_base.join(&name),
                        queue,
                    );
                } else {
                    let (mod_file, _) = resolve_module_file(sub_base, &name).unwrap_or_else(|| {
                        panic!(
                            "public module `pub mod {name};` declared in {relative} has no matching \
                             {name}.rs or {name}/mod.rs under {}",
                            sub_base.display()
                        )
                    });
                    queue.push(mod_file);
                }
            }
            syn::Item::Use(item_use)
                if matches!(item_use.vis, Visibility::Public(_))
                    && !has_cfg_test(&item_use.attrs) =>
            {
                let mut paths = Vec::new();
                collect_use_paths(&item_use.tree, &mut Vec::new(), &mut paths);
                for segments in paths {
                    if let Some(target) =
                        resolve_reexported_module_file(src_dir, sub_base, &segments)
                    {
                        queue.push(target);
                    }
                }
            }
            _ => {}
        }
    }
}

fn scan_public_module_tree_at(root: &Path, src_dir: &Path, violations: &mut Vec<String>) {
    let lib_rs = src_dir.join("lib.rs");
    assert!(
        lib_rs.is_file(),
        "guarded crate lib.rs missing: {}",
        lib_rs.display()
    );

    let mut queue = vec![lib_rs];
    let mut visited = HashSet::new();
    while let Some(file) = queue.pop() {
        if !visited.insert(file.clone()) {
            continue;
        }
        let relative = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("failed to read {relative}: {err}"));
        let parsed = syn::parse_file(&source)
            .unwrap_or_else(|err| panic!("failed to parse {relative}: {err}"));
        if has_cfg_test(&parsed.attrs) {
            continue;
        }
        let mut visitor = UnboxedPubAsyncVisitor {
            file: relative.clone(),
            violations: Vec::new(),
        };
        visitor.visit_file(&parsed);
        violations.extend(visitor.violations);

        let parent_dir = file.parent().expect("module file parent");
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let sub_base = if stem == "lib" || stem == "mod" {
            parent_dir.to_path_buf()
        } else {
            parent_dir.join(stem)
        };
        collect_public_targets_from_items(&parsed.items, &relative, src_dir, &sub_base, &mut queue);
    }
}

fn scan_public_module_tree(root: &Path, crate_name: &str, violations: &mut Vec<String>) {
    let src_dir = root.join("crates").join(crate_name).join("src");
    scan_public_module_tree_at(root, &src_dir, violations);
}

#[test]
fn guarded_crates_box_concrete_public_async_entry_points() {
    let root = repo_root();
    let mut crates = opt_level_z_workspace_crates(&root);
    assert!(
        !crates.is_empty(),
        "expected workspace opt-level = \"z\" crates in root Cargo.toml"
    );
    for name in ALWAYS_GUARDED_CRATES {
        crates.insert((*name).to_string());
    }
    for name in PUBLIC_SURFACE_GUARDED_CRATES {
        crates.remove(*name);
    }
    let mut violations = Vec::new();

    for crate_name in &crates {
        let src_dir = root.join("crates").join(crate_name).join("src");
        assert!(
            src_dir.is_dir(),
            "guarded crate directory missing: {}",
            src_dir.display()
        );
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        files.sort();

        for file in files {
            let relative = file
                .strip_prefix(&root)
                .expect("file under repo root")
                .to_string_lossy()
                .replace('\\', "/");
            if EXEMPT_FILES.contains(&relative.as_str()) {
                continue;
            }
            let source = std::fs::read_to_string(&file)
                .unwrap_or_else(|err| panic!("failed to read {relative}: {err}"));
            violations.extend(scan_source(&relative, &source));
        }
    }

    for crate_name in PUBLIC_SURFACE_GUARDED_CRATES {
        scan_public_module_tree(&root, crate_name, &mut violations);
    }

    assert!(
        violations.is_empty(),
        "Concrete `pub async fn` or `pub fn -> impl Future` items in guarded crates \
         re-monomorphize across LTO crate boundaries and leak `opt-level = \"z\"` crates \
         into `opt-level = 3` callers. Return `lpm_common::BoxFuture` (or \
         `lpm_common::LocalBoxFuture`) instead:\n{}",
        violations.join("\n")
    );
}

#[test]
fn guard_rejects_unboxed_concrete_pub_async_rpit_and_lifetime_where_clauses() {
    let sample = r#"
        pub async fn top_level_entry(path: &str) -> Result<(), String> {
            Ok(())
        }

        pub async fn lifetime_where<'a, 'b>(a: &'a str, b: &'b str)
        where
            'a: 'b,
        {
            let _ = (a, b);
        }

        pub fn opaque_future(path: &str) -> impl std::future::Future<Output = ()> + Send + '_ {
            async move { let _ = path; }
        }

        pub struct Client;

        impl Client {
            pub async fn fetch(&self) -> Result<(), String> {
                Ok(())
            }
        }
    "#;

    let violations = scan_source("sample.rs", sample);
    assert_eq!(
        violations,
        vec![
            "sample.rs: `pub async fn top_level_entry`".to_string(),
            "sample.rs: `pub async fn lifetime_where`".to_string(),
            "sample.rs: `pub fn opaque_future -> impl Future`".to_string(),
            "sample.rs: `pub async fn fetch`".to_string(),
        ]
    );
}

#[test]
fn guard_allows_generic_wrappers_generic_impls_and_all_cfg_test_forms() {
    let sample = r#"
        pub fn boxed_entry<'fut>(path: &'fut str) -> lpm_common::BoxFuture<'fut, ()> {
            Box::pin(async move { let _ = path; })
        }

        pub async fn scope<F: std::future::Future>(f: F) -> F::Output {
            f.await
        }

        pub async fn with_callback(cb: impl Fn(&str)) {
            cb("ok");
        }

        pub struct Wrapper<T>(T);
        impl<T> Wrapper<T> {
            pub async fn run(&self) {}
        }

        pub(crate) async fn internal_only() {}
        async fn private_only() {}

        #[cfg(test)]
        pub async fn test_helper() {}

        #[cfg(all(target_os = "macos", test))]
        pub async fn macos_test_helper() {}

        #[cfg(all(test, target_os = "linux"))]
        pub async fn linux_test_helper() {}

        #[cfg(test)]
        mod tests {
            pub async fn nested_test_helper() {}
        }
    "#;

    let violations = scan_source("sample.rs", sample);
    assert!(
        violations.is_empty(),
        "unexpected violations: {violations:?}"
    );

    let file_level_test = r#"
        #![cfg(test)]
        pub async fn file_test_helper() {}
    "#;
    assert!(scan_source("file_test.rs", file_level_test).is_empty());
}

#[test]
fn public_module_tree_guard_catches_pub_mod_and_pub_use_reexports() {
    let temp = tempfile::tempdir().expect("tempdir");
    let src = temp.path().join("src");
    std::fs::create_dir_all(src.join("internal")).expect("create internal dir");
    std::fs::write(
        src.join("lib.rs"),
        r#"
            mod private_only;
            mod internal;
            pub mod exposed;
            pub use internal::reexported::leaked_entry;
        "#,
    )
    .expect("write lib.rs");
    std::fs::write(
        src.join("private_only.rs"),
        "pub async fn unreachable_internal() {}",
    )
    .expect("write private_only.rs");
    std::fs::write(src.join("internal/mod.rs"), "pub mod reexported;")
        .expect("write internal/mod.rs");
    std::fs::write(
        src.join("internal/reexported.rs"),
        "pub async fn leaked_entry() {}",
    )
    .expect("write internal/reexported.rs");
    std::fs::write(src.join("exposed.rs"), "pub async fn direct_entry() {}")
        .expect("write exposed.rs");

    let mut violations = Vec::new();
    scan_public_module_tree_at(temp.path(), &src, &mut violations);
    violations.sort();
    assert_eq!(
        violations,
        vec![
            "src/exposed.rs: `pub async fn direct_entry`".to_string(),
            "src/internal/reexported.rs: `pub async fn leaked_entry`".to_string(),
        ]
    );
}

#[test]
#[should_panic(expected = "has no matching missing.rs or missing/mod.rs")]
fn public_module_tree_guard_fails_closed_when_pub_mod_file_is_missing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let src = temp.path().join("src");
    std::fs::create_dir_all(&src).expect("create src dir");
    std::fs::write(src.join("lib.rs"), "pub mod missing;").expect("write lib.rs");

    let mut violations = Vec::new();
    scan_public_module_tree_at(temp.path(), &src, &mut violations);
}

#[test]
fn public_module_tree_guard_resolves_flat_super_chained_super_and_inline_pub_mod() {
    let temp = tempfile::tempdir().expect("tempdir");
    let src = temp.path().join("src");
    std::fs::create_dir_all(src.join("outer")).expect("create outer dir");
    std::fs::create_dir_all(src.join("parent_box")).expect("create parent_box dir");
    std::fs::create_dir_all(src.join("inline_api")).expect("create inline_api dir");
    std::fs::write(
        src.join("lib.rs"),
        r#"
            mod sibling;
            mod deep_target;
            mod inline_target;
            mod parent_box;
            pub mod flat_api;
            pub mod outer;
            pub use parent_box::leaf::reexported_parent_item;
            pub mod inline_api {
                mod child;
                pub use crate::inline_target::from_inline;
                pub use crate::inline_api::child::from_inline_child;
            }
        "#,
    )
    .expect("write lib.rs");
    std::fs::write(
        src.join("flat_api.rs"),
        "pub use super::sibling::from_flat;",
    )
    .expect("write flat_api.rs");
    std::fs::write(src.join("sibling.rs"), "pub async fn from_flat() {}")
        .expect("write sibling.rs");
    std::fs::write(src.join("outer/mod.rs"), "pub mod inner;").expect("write outer/mod.rs");
    std::fs::write(
        src.join("outer/inner.rs"),
        "pub use super::super::deep_target::from_chained_super;",
    )
    .expect("write outer/inner.rs");
    std::fs::write(
        src.join("deep_target.rs"),
        "pub async fn from_chained_super() {}",
    )
    .expect("write deep_target.rs");
    std::fs::write(
        src.join("parent_box/mod.rs"),
        "pub mod leaf;\npub async fn parent_item() {}",
    )
    .expect("write parent_box/mod.rs");
    std::fs::write(
        src.join("parent_box/leaf.rs"),
        "pub use super::parent_item as reexported_parent_item;",
    )
    .expect("write parent_box/leaf.rs");
    std::fs::write(
        src.join("inline_target.rs"),
        "pub async fn from_inline() {}",
    )
    .expect("write inline_target.rs");
    std::fs::write(
        src.join("inline_api/child.rs"),
        "pub async fn from_inline_child() {}",
    )
    .expect("write inline_api/child.rs");

    let mut violations = Vec::new();
    scan_public_module_tree_at(temp.path(), &src, &mut violations);
    violations.sort();
    assert_eq!(
        violations,
        vec![
            "src/deep_target.rs: `pub async fn from_chained_super`".to_string(),
            "src/inline_api/child.rs: `pub async fn from_inline_child`".to_string(),
            "src/inline_target.rs: `pub async fn from_inline`".to_string(),
            "src/parent_box/mod.rs: `pub async fn parent_item`".to_string(),
            "src/sibling.rs: `pub async fn from_flat`".to_string(),
        ]
    );
}
