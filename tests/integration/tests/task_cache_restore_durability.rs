//! A task cache restore issues no durability syncs: the cache entry stays
//! the durable copy, and a restore a crash interrupts is recovered or
//! abandoned on the next one. The restore tests count the syncs a restore
//! makes through the cache module's helpers; this guard keeps
//! `crates/lpm-task/src/cache/restore.rs` from calling a sync directly,
//! where the count wouldn't see it.

use std::fs;
use std::path::Path;

use syn::visit::Visit;

const SYNC_METHODS: &[&str] = &["sync_all", "sync_data"];
const SYNC_FUNCTIONS: &[&str] = &[
    "sync_file",
    "sync_open_directory",
    "fsync",
    "fdatasync",
    "FlushFileBuffers",
    "open_or_create_directory",
];
const SYNC_CONSTANTS: &[&str] = &["F_FULLFSYNC", "F_BARRIERFSYNC"];

#[derive(Default)]
struct DurabilitySyncs {
    found: Vec<String>,
}

impl<'ast> Visit<'ast> for DurabilitySyncs {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !attributes_are_test_only(&module.attrs) {
            syn::visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !attributes_are_test_only(&function.attrs) {
            syn::visit::visit_item_fn(self, function);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !attributes_are_test_only(&function.attrs) {
            syn::visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_expr_method_call(&mut self, expression: &'ast syn::ExprMethodCall) {
        let method = expression.method.to_string();
        if SYNC_METHODS.contains(&method.as_str()) {
            self.found.push(format!(".{method}()"));
        }
        syn::visit::visit_expr_method_call(self, expression);
    }

    fn visit_expr_call(&mut self, expression: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = expression.func.as_ref()
            && let Some(last) = path.path.segments.last()
        {
            let name = last.ident.to_string();
            if SYNC_FUNCTIONS.contains(&name.as_str()) {
                self.found.push(format!("{name}()"));
            } else if name == "open_or_create_directory_with"
                && !matches!(
                    expression.args.iter().nth(3),
                    Some(syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Bool(durable),
                        ..
                    })) if !durable.value
                )
            {
                self.found
                    .push("open_or_create_directory_with() not passed `false` for durable".into());
            }
        }
        syn::visit::visit_expr_call(self, expression);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        for segment in &path.segments {
            let name = segment.ident.to_string();
            if SYNC_CONSTANTS.contains(&name.as_str()) {
                self.found.push(name);
            }
        }
        syn::visit::visit_path(self, path);
    }
}

fn attributes_are_test_only(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("test")
            || (attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Meta>()
                    .is_ok_and(|predicate| predicate.path().is_ident("test")))
    })
}

fn syncs_in(source: &str) -> Vec<String> {
    let syntax = syn::parse_file(source).expect("parse Rust source");
    let mut syncs = DurabilitySyncs::default();
    syncs.visit_file(&syntax);
    syncs.found
}

#[test]
fn task_cache_restore_source_calls_no_durability_sync() {
    let restore =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/lpm-task/src/cache/restore.rs");
    let source = fs::read_to_string(&restore)
        .unwrap_or_else(|error| panic!("read {}: {error}", restore.display()));

    let syncs = syncs_in(&source);

    assert!(
        syncs.is_empty(),
        "crates/lpm-task/src/cache/restore.rs syncs to disk: {syncs:?}"
    );
}

#[test]
fn durability_sync_guard_finds_each_kind_of_sync_outside_tests() {
    let source = r"
        fn restore(file: &File, dir: &Dir, parent: &Dir) {
            file.sync_all();
            file.sync_data();
            sync_file(file);
            sync_open_directory(dir);
            rustix::fs::fsync(file);
            open_or_create_directory(parent, NAME, true, LABEL);
            open_or_create_directory_with(parent, NAME, true, true, LABEL);
            open_or_create_directory_with(parent, NAME, true, false, LABEL);
            libc::fcntl(fd, libc::F_FULLFSYNC);
        }

        #[cfg(test)]
        fn helper(file: &File) {
            file.sync_all();
        }

        #[cfg(test)]
        mod tests {
            fn helper(file: &File) {
                file.sync_all();
            }
        }
    ";

    assert_eq!(
        syncs_in(source),
        [
            ".sync_all()",
            ".sync_data()",
            "sync_file()",
            "sync_open_directory()",
            "fsync()",
            "open_or_create_directory()",
            "open_or_create_directory_with() not passed `false` for durable",
            "F_FULLFSYNC",
        ]
    );
}
