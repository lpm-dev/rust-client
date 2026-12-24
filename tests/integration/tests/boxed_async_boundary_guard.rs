use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{
    Attribute, ImplItemFn, ItemFn, ItemImpl, ItemMod, ReturnType, Signature, Type, TypeParamBound,
    Visibility,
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

fn scan_public_module_tree(root: &Path, crate_name: &str, violations: &mut Vec<String>) {
    let lib_rs = root
        .join("crates")
        .join(crate_name)
        .join("src")
        .join("lib.rs");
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
            .expect("file under repo root")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&file)
            .unwrap_or_else(|err| panic!("failed to read {relative}: {err}"));
        let parsed = syn::parse_file(&source)
            .unwrap_or_else(|err| panic!("failed to parse {relative}: {err}"));
        let mut visitor = UnboxedPubAsyncVisitor {
            file: relative,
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
        for item in &parsed.items {
            if let syn::Item::Mod(item_mod) = item
                && matches!(item_mod.vis, Visibility::Public(_))
                && item_mod.content.is_none()
                && !has_cfg_test(&item_mod.attrs)
            {
                let name = item_mod.ident.to_string();
                let file_cand = sub_base.join(format!("{name}.rs"));
                let dir_cand = sub_base.join(&name).join("mod.rs");
                if file_cand.is_file() {
                    queue.push(file_cand);
                } else if dir_cand.is_file() {
                    queue.push(dir_cand);
                }
            }
        }
    }
}

#[test]
fn guarded_crates_box_concrete_public_async_entry_points() {
    let root = repo_root();
    let mut crates = opt_level_z_workspace_crates(&root);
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
