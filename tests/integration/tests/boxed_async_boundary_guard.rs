use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{Attribute, ImplItemFn, ItemFn, ItemImpl, ItemMod, Signature, Type, Visibility};

const GUARDED_CRATES: &[&str] = &[
    "lpm-auth",
    "lpm-cli-approval",
    "lpm-cli-cache",
    "lpm-cli-env",
    "lpm-cli-infra",
    "lpm-cli-install",
    "lpm-cli-mcp",
    "lpm-cli-self-update",
    "lpm-inspect",
    "lpm-plugin",
    "lpm-proxy",
    "lpm-registry",
    "lpm-resolver",
    "lpm-runtime",
    "lpm-sigstore",
    "lpm-triage-advisor",
    "lpm-tunnel",
    "lpm-vault",
];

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

fn is_cfg_test_attr(attr: &Attribute) -> bool {
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let mut is_test = false;
    let _ = attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("test") {
            is_test = true;
        } else if meta.path.is_ident("all") {
            let _ = meta.parse_nested_meta(|nested| {
                if nested.path.is_ident("test") {
                    is_test = true;
                }
                Ok(())
            });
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
    if sig.generics.type_params().next().is_some()
        || sig.generics.const_params().next().is_some()
        || sig.generics.where_clause.is_some()
    {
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
        if sig.asyncness.is_none() {
            return;
        }
        if has_generic_or_impl_arg(sig) {
            return;
        }
        self.violations
            .push(format!("{}: `pub async fn {}`", self.file, sig.ident));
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
        if has_cfg_test(&node.attrs) || node.trait_.is_some() {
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
    let mut visitor = UnboxedPubAsyncVisitor {
        file: relative.to_string(),
        violations: Vec::new(),
    };
    visitor.visit_file(&parsed);
    visitor.violations
}

#[test]
fn guarded_crates_box_concrete_public_async_entry_points() {
    let root = repo_root();
    let mut violations = Vec::new();

    for crate_name in GUARDED_CRATES {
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

    assert!(
        violations.is_empty(),
        "Concrete `pub async fn` items in guarded crates re-monomorphize across LTO crate \
         boundaries and leak `opt-level = \"z\"` crates into `opt-level = 3` callers. \
         Return `lpm_common::BoxFuture` (or `lpm_common::LocalBoxFuture`) instead:\n{}",
        violations.join("\n")
    );
}

#[test]
fn guard_rejects_unboxed_concrete_pub_async_fn_and_method() {
    let sample = r#"
        pub async fn top_level_entry(path: &str) -> Result<(), String> {
            Ok(())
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
            "sample.rs: `pub async fn fetch`".to_string(),
        ]
    );
}

#[test]
fn guard_allows_generic_scope_wrappers_private_async_and_cfg_test_items() {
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

        pub(crate) async fn internal_only() {}
        async fn private_only() {}

        #[cfg(test)]
        pub async fn test_helper() {}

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
}
